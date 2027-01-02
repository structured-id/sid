// SPDX-License-Identifier: AGPL-3.0-only
//! Shared test infrastructure for sid-server integration tests.
//!
//! Provides MockStorage (in-memory StorageBackend) and helper functions
//! to construct gRPC service instances for testing.

#![allow(dead_code)]

pub mod guarded_auth;
pub mod mock_storage;
pub mod native_client;
pub mod oauth_client;
pub mod opaque_client;
pub mod smtp_relay;
pub mod zkpp_client;

#[path = "../../../../tests/support/crypto.rs"]
pub mod crypto;

use sid_authn::account_closure::AccountClosureService;
use sid_authn::data_export::DataExportService;
use sid_authn::jwt::JwtService;
use sid_authn::magic_link::MagicLinkService;
use sid_authn::oauth2::OAuth2Server;
use sid_authn::opaque::{OpaqueRouter, PallasOpaque};
use sid_authn::opaque_zkpp::{ZkppConfig, ZkppOpaqueServer};
use sid_authn::revocation_cache::RevocationCache;
use sid_authn::revocation_cascade::RevocationCascadeService;
use sid_authn::webauthn::WebAuthnServer;
use sid_core::models::{Profile, ProfileId, Session};
use sid_pake_core::verifier::ZkppVerifier;
use sid_plugin::StorageBackend;
use sid_plugin::audit::{AuditLog, VerifyResult};
use sid_plugin::cache::NoCacheBackend;
use sid_plugin::crypto::OpaqueOperations;
use sid_plugin::event_bus::InProcessEventBus;
use sid_server::feature_flags::FeatureFlagService;
use sid_server::grpc::{
    admin_service::AdminServiceImpl,
    auth_service::AuthServiceImpl,
    flow_service::{FlowActionServiceImpl, FlowConfigServiceImpl},
    identity_service::IdentityServiceImpl,
    project_service::ProjectServiceImpl,
    security_service::SecurityServiceImpl,
};
use std::sync::Arc;
use url::Url;

use jiff::{SignedDuration, Timestamp};
use mock_storage::MockStorage;

/// The bytes of the challenge `options` ask an authenticator to sign: client
/// data carries it Base64URL-encoded (WebAuthn Level 3 §5.1.8, §5.1.9).
pub fn challenge_of(options: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let options: serde_json::Value = serde_json::from_slice(options).unwrap();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(options["publicKey"]["challenge"].as_str().unwrap())
        .unwrap()
}

/// No-op audit log for tests that don't need audit verification.
struct NoOpAuditLog;

#[async_trait::async_trait]
impl AuditLog for NoOpAuditLog {
    async fn log(
        &self,
        _chain_id: &str,
        _entry: sid_core::models::audit::AuditEntry,
    ) -> Result<sid_core::models::audit::AuditRecord, sid_core::models::audit::AuditError> {
        Err(sid_core::models::audit::AuditError::WriteFailed(
            "NoOpAuditLog".into(),
        ))
    }

    async fn query(
        &self,
        _chain_id: &str,
        _from: Option<Timestamp>,
        _to: Option<Timestamp>,
    ) -> Result<Vec<sid_core::models::audit::AuditRecord>, sid_core::models::audit::AuditError>
    {
        Ok(vec![])
    }

    async fn verify_chain(
        &self,
        _chain_id: &str,
    ) -> Result<VerifyResult, sid_core::models::audit::AuditError> {
        Ok(VerifyResult {
            valid: true,
            records_verified: 0,
            first_broken_record: None,
        })
    }

    async fn list_chain_ids(&self) -> Result<Vec<String>, sid_core::models::audit::AuditError> {
        Ok(vec![])
    }
}

/// The period this test's keyed commands are named with, once a store
/// issued it ([`adopt_operation_period`]); a [`MockStorage`] issues period 1.
static OPERATION_PERIOD: std::sync::OnceLock<sid_core::models::OperationPeriod> =
    std::sync::OnceLock::new();

/// Take the period `storage` issues as the one this test's commands carry,
/// as a client obtains it before its first submission. Each test runs in
/// its own process, so one test adopts one period.
pub async fn adopt_operation_period(storage: &dyn sid_plugin::OperationResultStore) {
    let period = storage
        .current_operation_period(Timestamp::now(), SignedDuration::from_hours(1))
        .await
        .expect("the store issues a period")
        .period;
    assert_eq!(*OPERATION_PERIOD.get_or_init(|| period), period);
}

/// A PostgreSQL installation of the test's own, a copy of the template the
/// run migrated once, removed when the returned guard drops: the
/// installation policies it reads start unset, so policies other tests store
/// in the shared database never reach it.
#[allow(dead_code)]
pub async fn own_pg_installation() -> (
    Arc<dyn StorageBackend>,
    sid_storage::testing::IsolatedPostgres,
) {
    let installation = sid_storage::testing::IsolatedPostgres::new().await;
    (Arc::new(installation.backend().clone()), installation)
}

/// The installation organization's local issuer, provisioned in `storage`.
pub async fn installation_issuer(storage: &dyn StorageBackend) -> sid_core::models::OidcIssuer {
    use sid_core::models::{
        AuditEntry, IssuerAuthority, IssuerHandle, IssuerId, IssuerPublicKey, IssuerSigningKey,
        OidcIssuer,
    };
    let org = sid_authn::instance_org::ensure(storage).await.unwrap();
    let now = Timestamp::from_millisecond(Timestamp::now().as_millisecond()).unwrap();
    let handle = IssuerHandle::generate();
    let issuer = OidcIssuer {
        id: IssuerId::generate(),
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org.id,
        created_at: now,
    };
    let key = IssuerSigningKey {
        issuer_id: issuer.id,
        generation: 1,
        key_id: "kid".into(),
        public_key: IssuerPublicKey::Ed25519([1; 32]),
        sealed_private_key: vec![1],
        created_at: now,
        published_at: Some(now),
        activated_at: Some(now),
    };
    storage
        .insert_oidc_issuer(&issuer, &[key], AuditEntry::system("test", "issuer").into())
        .await
        .unwrap();
    issuer
}

/// A new command's operation context: a fresh key under the adopted period.
pub fn new_operation_context() -> sid_core::models::OperationContext {
    let period = *OPERATION_PERIOD.get_or_init(|| sid_core::models::OperationPeriod::new(1));
    sid_core::models::OperationContext::new(
        sid_core::models::OperationKey::parse(&uuid::Uuid::new_v4().to_string()).unwrap(),
        period,
    )
}

/// `metadata` naming one new command: a fresh key under the adopted period.
pub fn name_new_command(metadata: &mut tonic::metadata::MetadataMap) {
    sid_infra::authn::operation::insert_context(metadata, &new_operation_context());
}

/// `metadata` naming the command `key` under the adopted period: the same
/// key names a retry of it.
pub fn name_command(metadata: &mut tonic::metadata::MetadataMap, key: &str) {
    let mut context = new_operation_context();
    context.key = sid_core::models::OperationKey::parse(key).unwrap();
    sid_infra::authn::operation::insert_context(metadata, &context);
}

/// A stored credential's id as a request names it.
#[allow(dead_code)]
pub fn wire_credential_id(id: sid_core::models::CredentialId) -> sid_ids_proto::CredentialId {
    sid_ids::CredentialId::from_uuid(id.0)
        .expect("a stored credential id")
        .into()
}

/// A stored login handle's id as a request names it.
#[allow(dead_code)]
pub fn wire_principal_id(id: sid_core::models::PrincipalId) -> sid_ids_proto::PrincipalId {
    sid_ids::PrincipalId::from_uuid(id.0)
        .expect("a stored principal id")
        .into()
}

/// The shared cache of the test stack (Redis 63799).
#[allow(dead_code)]
pub async fn test_redis() -> Arc<dyn sid_plugin::cache::CacheBackend> {
    let url =
        std::env::var("SID_TEST_REDIS_URL").unwrap_or_else(|_| "redis://localhost:63799".into());
    sid_infra::shared_cache(Some(&url))
        .await
        .expect("the test stack's Redis")
}

/// An audit log keeping the entries written to it, in order, with their
/// chains, for tests asserting what was recorded.
#[derive(Default)]
#[allow(dead_code)]
pub struct RecordingAuditLog {
    entries: std::sync::Mutex<Vec<(String, sid_core::models::audit::AuditEntry)>>,
}

#[allow(dead_code)]
impl RecordingAuditLog {
    /// A shared, empty log.
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Every `(chain, entry)` written so far.
    pub fn entries(&self) -> Vec<(String, sid_core::models::audit::AuditEntry)> {
        self.entries.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl AuditLog for RecordingAuditLog {
    async fn log(
        &self,
        chain_id: &str,
        entry: sid_core::models::audit::AuditEntry,
    ) -> Result<sid_core::models::audit::AuditRecord, sid_core::models::audit::AuditError> {
        let record = sid_core::models::audit::AuditRecord {
            id: uuid::Uuid::now_v7().to_string(),
            timestamp: Timestamp::now(),
            chain_id: chain_id.to_owned(),
            sequence: 0,
            actor_id: entry.actor_id.clone(),
            actor_type: entry.actor_type,
            action: entry.action.clone(),
            resource: entry.resource.clone(),
            outcome: entry.outcome,
            metadata: entry.metadata.clone(),
            ip_address: entry.ip_address,
            device_id: entry.device_id.clone(),
            prev_hash: sid_core::models::audit::AuditDigest::GENESIS,
            hash: sid_core::models::audit::AuditDigest::GENESIS,
        };
        self.entries
            .lock()
            .unwrap()
            .push((chain_id.to_owned(), entry));
        Ok(record)
    }

    async fn query(
        &self,
        _chain_id: &str,
        _from: Option<Timestamp>,
        _to: Option<Timestamp>,
    ) -> Result<Vec<sid_core::models::audit::AuditRecord>, sid_core::models::audit::AuditError>
    {
        Ok(vec![])
    }

    async fn verify_chain(
        &self,
        _chain_id: &str,
    ) -> Result<VerifyResult, sid_core::models::audit::AuditError> {
        Ok(VerifyResult {
            valid: true,
            records_verified: 0,
            first_broken_record: None,
        })
    }

    async fn list_chain_ids(&self) -> Result<Vec<String>, sid_core::models::audit::AuditError> {
        Ok(vec![])
    }
}

pub fn test_jwt() -> Arc<JwtService> {
    Arc::new(test_jwt_service())
}

/// The installation's token service of every test server.
pub fn test_jwt_service() -> JwtService {
    let private_pem = include_bytes!("../../../sid-authn/tests/fixtures/test_ed25519_private.pem");
    let public_pem = include_bytes!("../../../sid-authn/tests/fixtures/test_ed25519_public.pem");
    JwtService::new(
        private_pem,
        public_pem,
        "https://sid.example.com".to_string(),
    )
    .expect("JWT creation failed")
}

/// An empty revocation cache, as a freshly started server has.
pub fn test_revocation() -> Arc<RevocationCache> {
    Arc::new(RevocationCache::new(
        std::time::Duration::from_secs(900),
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
    ))
}

/// A WebAuthn server keeping its ceremony state in `storage`, as a server
/// does.
pub fn test_webauthn(storage: Arc<dyn StorageBackend>) -> Arc<WebAuthnServer> {
    let origin = Url::parse("https://sid.example.com").unwrap();
    Arc::new(
        WebAuthnServer::new("sid.example.com", &origin, storage, test_key_manager())
            .expect("WebAuthn creation failed"),
    )
}

pub fn test_opaque_router() -> Arc<OpaqueRouter> {
    let primary = Box::new(PallasOpaque::new());
    let setup = primary.create_setup(None).unwrap();
    opaque_router(primary, setup)
}

/// An OPAQUE router whose server setup is the one stored in `storage`, as a
/// server process loads it on start.
#[allow(dead_code)]
pub async fn stored_opaque_router(storage: &dyn StorageBackend) -> Arc<OpaqueRouter> {
    let primary = Box::new(PallasOpaque::new());
    let setup = sid_authn::opaque::server_setup::load_or_create(
        storage,
        storage,
        test_key_manager().as_ref(),
        sid_authn::installation_dek::InstallationDekWrapping::FieldKeys,
        primary.as_ref(),
    )
    .await
    .expect("stored OPAQUE setup");
    opaque_router(primary, setup)
}

fn opaque_router(
    primary: Box<PallasOpaque>,
    setup: sid_plugin::crypto::OpaqueSetupHandle,
) -> Arc<OpaqueRouter> {
    Arc::new(OpaqueRouter::new(primary, setup))
}

pub fn test_profile() -> Profile {
    Profile::new(Some("alice"))
}

/// The password whose legacy hash [`LEGACY_HASH`] is.
pub const LEGACY_PASSWORD: &str = "right";
/// bcrypt hash (cost 4) of [`LEGACY_PASSWORD`], as an imported legacy password.
pub const LEGACY_HASH: &str = "$2b$04$eRzmeciDokem1Nq176hkIuDFn./QFPLjp9ODMCuBml/ZVTjW1sHg2";

/// A legacy password credential of `profile`: [`LEGACY_PASSWORD`].
pub fn legacy_password(profile: ProfileId) -> sid_core::models::Credential {
    sid_core::models::Credential::new(
        profile,
        sid_core::models::CredentialType::LegacyHash,
        LEGACY_HASH.as_bytes().to_vec(),
        None,
    )
}

/// Whether signing in as `principal` reaches `profile`. The profile gets a
/// legacy password and a migration start is tried with it: only a route to
/// a profile holding that password verifies it (the empty OPAQUE request is
/// then the first thing refused); anything else is refused like an unknown
/// account. Every probed profile keeps the password, so after probing one
/// profile a `true` for another only proves a route to one of them.
pub async fn routes_to(svc: &TestServices, principal: &str, profile: ProfileId) -> bool {
    use sid_proto::sid::v1::auth_service_server::AuthService;

    svc.storage
        .create_credential(
            &legacy_password(profile),
            sid_core::models::AuditEntry::system("test", "setup").into(),
        )
        .await
        .expect("legacy password stored");
    let answer = svc
        .auth
        .legacy_migrate_start(tonic::Request::new(
            sid_proto::sid::v1::LegacyMigrateStartRequest {
                principal: principal.to_string(),
                password: LEGACY_PASSWORD.to_string(),
                opaque_registration_request: vec![],
            },
        ))
        .await;
    match answer {
        Err(status) if status.code() == tonic::Code::InvalidArgument => true,
        Err(status) if status.code() == tonic::Code::Unauthenticated => false,
        other => panic!("unexpected migration start answer: {other:?}"),
    }
}

/// The stored consent of `profile` to `client_id`: every scope the client may
/// be granted, for its default resource, as an approval on the consent page
/// records it, so any request of that client is covered; a consent already
/// held is kept.
pub async fn consented(
    storage: &dyn sid_plugin::StorageBackend,
    profile: sid_core::models::ProfileId,
    client_id: &str,
) {
    if storage
        .get_consent_by_client(profile, client_id)
        .await
        .unwrap()
        .is_some()
    {
        return;
    }
    let client = storage
        .get_oauth2_client(client_id)
        .await
        .unwrap()
        .expect("the client");
    let resource = client.default_resource.expect("the client's resource");
    let mut consent = sid_core::models::ConsentRecord::new(profile, client_id);
    consent.grant_scopes(resource, &client.allowed_scopes);
    // The holder decided on every claim those scopes ask for: none shared,
    // so the review is not owed and nothing is disclosed.
    for name in sid_core::models::consent::scope_claims(&client.allowed_scopes) {
        consent.grant_claim(
            name,
            sid_core::models::ClaimType::Data,
            sid_core::models::ConsentMode::Static,
        );
        if let Some(grant) = consent.grants.last_mut() {
            grant.revoke();
        }
    }
    consent.as_requested().unwrap().grant();
    storage
        .create_consent(
            &consent,
            sid_core::models::AuditEntry::system("test", "consent").into(),
        )
        .await
        .unwrap();
}

/// The test client. A test that needs a code without the consent review
/// records the holder's consent first ([`consented`]).
pub fn test_client() -> sid_core::models::OAuth2Client {
    sid_core::models::OAuth2Client {
        client_id: "test-client".to_string(),
        project_id: sid_core::models::ProjectId::SYSTEM,
        application_id: sid_core::models::ApplicationId::generate(),
        default_resource: None,
        application_type: sid_core::models::ApplicationType::Spa,
        client_secret_hash: None,
        jwks: None,
        participant_admission: None,
        redirect_uris: vec!["https://app.sid.example.com/callback".to_string()],
        allowed_scopes: vec!["openid".into(), "profile".into(), "email".into()],
        grant_types: vec!["authorization_code".into(), "refresh_token".into()],
        client_name: "Test App".to_string(),
        logo_uri: None,
        active: true,
        token_endpoint_auth_method: sid_core::models::TokenEndpointAuthMethod::None,
        response_types: vec!["code".into()],
        subject_type: sid_core::models::SubjectType::Public,
        id_token_signed_response_alg: sid_core::models::SigningAlgorithm::Rs256,
        sector_identifier_uri: None,
        contacts: vec![],
        client_id_issued_at: Timestamp::now(),
        client_secret_expires_at: None,
        registration_iat: None,
        registration_access_token_hash: None,
        required_acr: None,
        required_amr: vec![],
        enforcement_mode: sid_core::models::EnforcementMode::Audit,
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
        login_strategy: sid_core::models::LoginStrategy::LocalFirst,
        show_federation_button: true,
        federation_timeout_ms: 500,
        unified_input: false,
        org_id: Some(test_org()),
        revision: 0,
        created_at: Timestamp::now(),
    }
}

/// Store `client` as the client role of an application of its own, the way
/// an administrator registers one.
#[allow(dead_code)]
pub async fn store_client(
    storage: &dyn sid_plugin::StorageBackend,
    client: &sid_core::models::OAuth2Client,
) -> sid_core::Result<()> {
    let app = sid_core::models::Application {
        id: client.application_id,
        project_id: client.project_id,
        name: client.client_name.clone(),
        system: None,
        operated_by_organization: false,
        pages: None,
        revision: 0,
        created_at: client.created_at,
        updated_at: client.created_at,
    };
    storage
        .create_application(
            &app,
            Some(client),
            None,
            sid_core::models::AuditEntry::system("test", "application").into(),
        )
        .await
}

/// Issue a bearer token for a profile with given scopes.
pub fn issue_token(jwt: &JwtService, profile: &Profile, scopes: &[String]) -> String {
    let session = Session::new(
        profile.id,
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    jwt.issue_access_token(
        &profile.id.to_string(),
        Some(&profile.id.to_string()),
        &profile.roles,
        &session,
        scopes,
        None,
        None,
    )
    .unwrap()
}

/// An access token the installation's OIDC issuer gives the test client for
/// `profile`, as the token endpoint issues it (no `pid`, issuer `iss`, the
/// issuer's UserInfo resource as `aud`, the client as `client_id`).
#[allow(dead_code)]
pub async fn issue_application_token(
    svc: &TestServices,
    profile: &Profile,
    scopes: &[String],
) -> String {
    issue_application_token_to(svc, profile, scopes, "test-client").await
}

/// The OAuth `error` code a refusal carries in its ErrorInfo metadata
/// (RFC 6749 §5.2).
#[allow(dead_code)]
pub fn oauth_error(status: &tonic::Status) -> Option<String> {
    tonic_types::StatusExt::get_details_error_info(status)
        .and_then(|info| info.metadata.get("oauthError").cloned())
}

/// The ErrorInfo reason a refusal carries.
#[allow(dead_code)]
pub fn error_reason(status: &tonic::Status) -> Option<String> {
    tonic_types::StatusExt::get_details_error_info(status).map(|info| info.reason)
}

/// Client id of [`confidential_client`].
#[allow(dead_code)]
pub const CONFIDENTIAL_CLIENT: &str = "confidential-client";
/// Secret of [`confidential_client`].
#[allow(dead_code)]
pub const CONFIDENTIAL_SECRET: &str = "confidential-client-secret";

/// A confidential client of the installation's issuer, registered for HTTP
/// Basic (the RFC 7591 §2 default).
#[allow(dead_code)]
pub fn confidential_client() -> sid_core::models::OAuth2Client {
    let mut client = test_client();
    client.client_id = CONFIDENTIAL_CLIENT.into();
    client.application_id = sid_core::models::ApplicationId::generate();
    client.application_type = sid_core::models::ApplicationType::Web;
    client.client_secret_hash = Some(
        OAuth2Server::hash_client_secret(CONFIDENTIAL_SECRET)
            .unwrap()
            .into_bytes(),
    );
    client.token_endpoint_auth_method =
        sid_core::models::TokenEndpointAuthMethod::ClientSecretBasic;
    client
}

/// `message` sent by `client_id` authenticating with HTTP Basic `secret`
/// (RFC 6749 §2.3.1).
#[allow(dead_code)]
pub fn as_client<T>(message: T, client_id: &str, secret: &str) -> tonic::Request<T> {
    use base64::Engine;
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    let mut request = tonic::Request::new(message);
    request.metadata_mut().insert(
        "authorization",
        format!("Basic {credentials}").parse().unwrap(),
    );
    request
}

/// Whether `token` is an access token the installation's issuer vouches for
/// now: signed by it for a client, unexpired and unrevoked.
#[allow(dead_code)]
pub async fn token_active(svc: &TestServices, token: &str) -> bool {
    let verifier = svc.issuers.verifier(&svc.issuer).await.unwrap();
    match verifier.validate_access_token(token) {
        Ok(claims) => !sid_authn::caller::check_revocation(&svc.revocation_cache, &claims)
            .await
            .unwrap(),
        Err(_) => false,
    }
}

/// An access token the installation's OIDC issuer gives `client_id` for
/// `profile`, as the token endpoint issues it for the issuer's UserInfo
/// resource.
#[allow(dead_code)]
pub async fn issue_application_token_to(
    svc: &TestServices,
    profile: &Profile,
    scopes: &[String],
    client_id: &str,
) -> String {
    let session = Session::new(
        profile.id,
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    // A real grant is redeemed from a stored session; its token lives only
    // as long as that session.
    svc.storage
        .create_session(
            &session,
            sid_core::models::AuditEntry::system("test", "session").into(),
        )
        .await
        .unwrap();
    let signer = svc.issuers.signer(&svc.issuer).await.unwrap();
    let userinfo = sid_authn::issuer::userinfo_endpoint(&svc.issuer.canonical_url);
    svc.jwt
        .issuance()
        .access_token_signed_by(
            signer.as_ref(),
            sid_authn::jwt::TokenAudience::Resource {
                indicator: &userinfo,
                client_id,
                grant: sid_authn::jwt::UserGrant::Delegated,
            },
            &profile.id.to_string(),
            None,
            &profile.roles,
            &session,
            scopes,
            None,
            None,
        )
        .unwrap()
}

/// The installation issuer's UserInfo resource, which the test clients use
/// as their default token target.
#[allow(dead_code)]
pub async fn userinfo_resource(svc: &TestServices) -> sid_core::models::ResourceId {
    userinfo(svc).await.id
}

async fn userinfo(svc: &TestServices) -> sid_core::models::ProtectedResource {
    let indicator = sid_core::models::ResourceIndicator::parse(
        &sid_authn::issuer::userinfo_endpoint(&svc.issuer.canonical_url),
    )
    .unwrap();
    svc.storage
        .protected_resource_by_indicator(svc.issuer.id, &indicator)
        .await
        .unwrap()
        .expect("the UserInfo resource is provisioned")
}

/// Give `principal` the built-in token inspector role on `resource`, as an
/// administrator assigns it; returns the stored assignment.
#[allow(dead_code)]
pub async fn grant_inspection(
    svc: &TestServices,
    principal: sid_core::models::RoleAssignmentPrincipal,
    resource: sid_core::models::ResourceId,
) -> sid_core::models::RoleAssignment {
    let role = svc
        .storage
        .list_roles(sid_core::models::ProjectId::SYSTEM)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.key == sid_core::models::TOKEN_INSPECTOR_ROLE)
        .expect("the token inspector role is provisioned");
    let assignment =
        sid_core::models::RoleAssignment::new(principal, role.id).on_resource(resource);
    svc.storage
        .create_role_assignment(
            &assignment,
            sid_core::models::AuditEntry::system("test", "inspection").into(),
        )
        .await
        .unwrap();
    assignment
}

/// Give every client stored so far the UserInfo resource, as the services
/// do at start for the clients stored before them.
#[allow(dead_code)]
pub async fn open_userinfo_to_clients(svc: &TestServices) {
    svc.mock_storage.open_to_every_client(&userinfo(svc).await);
}

/// Issue a bearer token for a profile using a specific session.
/// Returns (token, session) so the session can be stored in MockStorage.
pub fn issue_token_with_session(
    jwt: &JwtService,
    profile: &Profile,
    scopes: &[String],
    session: Session,
) -> (String, Session) {
    let token = jwt
        .issue_access_token(
            &profile.id.to_string(),
            Some(&profile.id.to_string()),
            &profile.roles,
            &session,
            scopes,
            None,
            None,
        )
        .unwrap();
    (token, session)
}

/// A session of `profile` authenticated `minutes_ago` at `level`.
#[allow(dead_code)]
pub fn authenticated_session(
    profile: &Profile,
    level: sid_core::models::AuthLevel,
    minutes_ago: i64,
) -> Session {
    let mut session = Session::new(
        profile.id,
        None,
        Timestamp::now() + SignedDuration::from_hours(24),
    );
    session.assurance_level = level;
    session.authenticated_at = Timestamp::now() - SignedDuration::from_mins(minutes_ago);
    session
}

/// Store `session` and issue its bearer token, so handlers that read the
/// caller's session find it.
#[allow(dead_code)]
pub async fn stored_session_token(
    svc: &TestServices,
    profile: &Profile,
    session: Session,
) -> String {
    svc.storage
        .create_session(
            &session,
            sid_core::models::AuditEntry::system("test", "session").into(),
        )
        .await
        .unwrap();
    issue_token_with_session(&svc.jwt, profile, &["openid".to_string()], session).0
}

/// A fresh password session of `profile`, stored, as its bearer token.
#[allow(dead_code)]
pub async fn fresh_token(svc: &TestServices, profile: &Profile) -> String {
    let session = authenticated_session(profile, sid_core::models::AuthLevel::Basic, 0);
    stored_session_token(svc, profile, session).await
}

/// A byte budget for a test's bus subscription that no test event comes near.
#[allow(dead_code)]
pub fn budget() -> sid_plugin::event_bus::SubscriptionBudget {
    sid_plugin::event_bus::SubscriptionBudget::new(64 << 20)
}

/// Issue a bearer token for an admin profile.
pub fn issue_admin_token(jwt: &JwtService, profile_id: ProfileId) -> String {
    let mut admin_profile = Profile::new(Some("admin"));
    admin_profile.id = profile_id;
    admin_profile.roles = vec!["admin".to_string()];
    issue_token(
        jwt,
        &admin_profile,
        &["openid".to_string(), "profile".to_string()],
    )
}

/// `profile` as an installation administrator: the stored assignment the
/// authorization API requires beside the token's claim.
#[allow(dead_code)]
pub async fn assign_administrator(storage: &dyn sid_plugin::StorageBackend, profile: ProfileId) {
    use sid_core::models::{AuditEntry, Role, RoleAssignment, RoleAssignmentPrincipal};
    storage
        .ensure_system_project(AuditEntry::system("test", "system-project").into())
        .await
        .unwrap();
    sid_authz::builtin::ensure_installation_administrator_role(storage)
        .await
        .unwrap();
    storage
        .create_role_assignment(
            &RoleAssignment::new(
                RoleAssignmentPrincipal::Profile(profile),
                Role::installation_administrator().id,
            )
            .on_installation(),
            AuditEntry::system("test", "administrator").into(),
        )
        .await
        .unwrap();
}

/// A new stored installation administrator's bearer token.
#[allow(dead_code)]
pub async fn administrator_token(
    jwt: &JwtService,
    storage: &dyn sid_plugin::StorageBackend,
) -> String {
    let profile = Profile::new(Some(format!("admin-{}", uuid::Uuid::now_v7().simple())));
    storage
        .create_profile(
            &profile,
            sid_core::models::AuditEntry::system("test", "administrator").into(),
        )
        .await
        .unwrap();
    assign_administrator(storage, profile.id).await;
    issue_admin_token(jwt, profile.id)
}

/// A sign-in code for the account at `address` in `storage`, issued the way
/// RequestOtp issues it (emailed to that address), and its plaintext.
pub async fn issue_code(
    storage: &Arc<dyn StorageBackend>,
    address: &str,
) -> (sid_authn::otp::OtpRequestResult, String) {
    let assignment = storage
        .get_principal_by_value(sid_core::models::PrincipalType::Email, address)
        .await
        .unwrap()
        .as_ref()
        .and_then(sid_core::models::PrincipalAssignmentFence::of)
        .expect("the address is an account's login name");
    sid_authn::otp::OtpService::new(
        storage.clone(),
        sid_authn::otp::CodeDelivery {
            keys: test_key_manager(),
        },
    )
    .request_otp(
        sid_authn::otp::OtpPurpose::SignIn,
        address,
        sid_authn::otp::CodeDestination::Account {
            mailbox: address,
            assignment,
        },
    )
    .await
    .expect("issue a sign-in code")
}

/// The email code session `id` as VerifyOtp and ResendOtp name it.
pub fn otp_session(id: uuid::Uuid) -> Option<sid_ids_proto::OtpSessionId> {
    Some(
        sid_ids::OtpSessionId::from_uuid(id)
            .expect("an issued code session id")
            .into(),
    )
}

/// The stored credential `id` as a request names it.
pub fn credential_wire(id: sid_core::models::CredentialId) -> Option<sid_ids_proto::CredentialId> {
    Some(
        sid_ids::CredentialId::from_uuid(id.0)
            .expect("a stored credential id")
            .into(),
    )
}

/// The stored credential an answer names; an answer without a valid id
/// fails the test.
pub fn credential_of(id: &Option<sid_ids_proto::CredentialId>) -> sid_core::models::CredentialId {
    sid_core::models::CredentialId(
        sid_ids_proto::required(id.as_ref())
            .expect("the answer names its credential")
            .into_uuid(),
    )
}

/// The reset session `id` as VerifyPasswordReset names it.
pub fn reset_wire(id: sid_core::models::ResetSessionId) -> Option<sid_ids_proto::ResetSessionId> {
    Some(
        sid_ids::ResetSessionId::from_uuid(id.0)
            .expect("a stored reset session id")
            .into(),
    )
}

/// The magic link `id` as VerifyMagicLink names it.
pub fn magic_link(id: uuid::Uuid) -> Option<sid_ids_proto::MagicLinkId> {
    Some(
        sid_ids::MagicLinkId::from_uuid(id)
            .expect("an issued magic link id")
            .into(),
    )
}

/// The field-encryption key manager every test server uses.
/// The browser-facing settings of a test installation whose own URL is
/// `https://sid.example.com/`, over `storage`.
pub fn test_web_settings(
    storage: Arc<dyn sid_plugin::StorageBackend>,
) -> Arc<sid::web_settings::WebSettingsAdmin> {
    Arc::new(sid::web_settings::WebSettingsAdmin::new(
        storage,
        &url::Url::parse("https://sid.example.com").expect("a valid URL"),
    ))
}

/// The site of a test installation over `storage`, enrolled nowhere and
/// serving an organization of its own.
pub fn test_federation_site(
    storage: Arc<dyn sid_plugin::StorageBackend>,
) -> Arc<sid::federation_site::FederationSite> {
    let recipient = Arc::new(sid_fed::recipient::Recipient::new(
        storage.clone(),
        sid_fed::recipient::ClassicalVerdict,
    ));
    Arc::new(sid::federation_site::FederationSite::new(
        storage,
        test_key_manager(),
        recipient,
        sid_core::models::OrgId::generate(),
    ))
}

/// The mail settings of a test installation over `storage`, whose
/// environment configures no mail.
pub fn test_mail_settings(
    storage: Arc<dyn sid_plugin::StorageBackend>,
) -> sid::email_provider::MailSettings {
    sid::email_provider::MailSettings::new(storage, test_key_manager(), None)
}

/// A key manager over the server's own selection, aws-lc, which also
/// generates the issuers' RSA keys.
pub fn test_key_manager() -> Arc<dyn sid_keys::KeyManager> {
    key_manager_over(Arc::new(sid_crypto::AwsLcPrimitives::new()))
}

/// The same keys over the RustCrypto selection, which generates no RSA key:
/// a host whose issuers sign EdDSA only.
#[allow(dead_code)]
pub fn rustcrypto_key_manager() -> Arc<dyn sid_keys::KeyManager> {
    key_manager_over(Arc::new(sid_crypto::RustCryptoPrimitives::new()))
}

fn key_manager_over(
    crypto: Arc<dyn sid_crypto::CryptoPrimitives>,
) -> Arc<dyn sid_keys::KeyManager> {
    Arc::new(
        sid_keys::SoftwareKeyManager::new(
            secrecy::SecretBox::new(Box::new([0x5Au8; 32])),
            vec![sid_keys::KeyVersionParams::new(1, vec![0x01; 32], "key-v1")],
            crypto,
        )
        .expect("test key manager"),
    )
}

/// Store an email provider without credentials, as an administrator
/// configures one: authentication mail is offered only with a provider.
#[allow(dead_code)]
pub async fn configure_email_provider(storage: &dyn StorageBackend) {
    storage
        .upsert_email_provider_config(
            &sid_core::models::EmailProviderConfig {
                server: sid_core::models::MailServer::Custom {
                    host: "smtp.sid.example.com".into(),
                    port: 25,
                    encryption: sid_core::models::SmtpEncryption::None,
                },
                from_address: "noreply@sid.example.com".into(),
                from_display_name: String::new(),
                reply_to: String::new(),
                auth_type: sid_core::models::SmtpAuthMethod::None,
                username: String::new(),
                password: secrecy::SecretBox::new(Box::new(String::new())),
                xoauth2: None,
            },
            sid_core::models::AuditEntry::system("test", "email").into(),
        )
        .await
        .unwrap();
}

/// Bind the email key `key` to `holder` as registration does: with the
/// contact holding `mailbox`, the spelling login and reset mail goes to.
#[allow(dead_code)]
pub async fn bind_mailbox(
    storage: &dyn StorageBackend,
    holder: ProfileId,
    key: &str,
    mailbox: &str,
) {
    let now = Timestamp::now();
    let contact = sid_core::models::ProfileEmail {
        id: sid_core::models::ProfileEmailId::new(),
        profile_id: holder,
        email: mailbox.to_string(),
        label: sid_core::models::EmailLabel::Work,
        custom_label: None,
        is_primary: true,
        verified: true,
        verified_at: Some(now),
        code_confirmed_at: None,
        created_at: now,
        updated_at: now,
    };
    storage
        .create_profile_email(
            &contact,
            sid_core::models::AuditEntry::system("test", "contact").into(),
        )
        .await
        .unwrap();
    let mut principal =
        sid_core::models::Principal::new(holder, sid_core::models::PrincipalType::Email, key);
    principal.source_email_id = Some(contact.id);
    storage
        .save_principal(
            &principal,
            sid_core::models::AuditEntry::system("test", "principal").into(),
        )
        .await
        .unwrap();
}

/// A TOTP seed in the form the server stores it for `profile_id`.
#[allow(dead_code)]
pub async fn sealed_totp_seed(profile_id: ProfileId, seed: &[u8]) -> Vec<u8> {
    sid_authn::sealed_secret::seal(
        test_key_manager().as_ref(),
        &sid_authn::sealed_secret::totp_context(profile_id),
        seed,
    )
    .await
    .expect("seal test seed")
}

/// A trusted issuer's subject newly assigned to `profile`, as a federated
/// entry's host resolves the Profile its return admits.
#[allow(dead_code)]
pub async fn federated_assignment(
    storage: &dyn StorageBackend,
    profile: ProfileId,
) -> sid_core::models::PrincipalAssignmentFence {
    let principal = sid_core::models::Principal::new_federated_subject(
        profile,
        "https://central.sid.example.com/i/c",
        &uuid::Uuid::now_v7().to_string(),
    );
    storage
        .save_principal(
            &principal,
            sid_core::models::AuditEntry::system("test", "principal").into(),
        )
        .await
        .expect("the assignment");
    let stored = storage
        .get_principal_by_value(
            sid_core::models::PrincipalType::FederatedSubject,
            &principal.value,
        )
        .await
        .unwrap()
        .expect("the stored principal");
    sid_core::models::PrincipalAssignmentFence::of(&stored).expect("assigned to its Profile")
}

/// What a relying party's session records of the tokens it was issued: an
/// issuer and a subject of its own.
#[allow(dead_code)]
pub fn issued_subject() -> sid_core::models::IssuedSubject {
    sid_core::models::IssuedSubject {
        issuer_id: sid_core::models::IssuerId::generate(),
        sub: uuid::Uuid::now_v7(),
    }
}

/// The installation organization of every test server: applications the
/// services register, and test clients built by hand, belong to it.
#[allow(dead_code)]
pub fn test_org() -> sid_core::models::OrgId {
    sid_core::models::OrgId::parse("0192f3a4-7c1e-7b2a-8000-00000000c0de").unwrap()
}

/// Optional server capabilities a test enables.
struct Options {
    /// The ZKPP verifiers and configuration; the server is built on the
    /// services' own OPAQUE router, as a server start builds it. None leaves
    /// ZKPP off.
    zkpp: Option<(Vec<ZkppVerifier>, ZkppConfig)>,
    magic_links: bool,
    /// The security policy; None keeps the CE default.
    security_policy: Option<sid_core::models::SecurityPolicy>,
    /// The base issuer's browser-session cookie; None derives it from the
    /// issuer's handle, as a server start does.
    browser_cookie: Option<sid_authn::browser_session::BrowserCookie>,
    /// Configure no browser sign-in page, as a deployment without one runs.
    without_sign_in_page: bool,
    /// The host's login policy source; None keeps the fixed requirements.
    login_policy: Option<Arc<dyn sid_authn::login_policy::LoginPolicySource>>,
    /// The host's admission of the local sign-in; None keeps the sign-in
    /// page the only page running local ceremonies.
    local_admission: Option<Arc<dyn sid_authn::login_policy::LocalSignInAdmission>>,
    /// Name no WebAuthn relying party, as an installation reached at an IP
    /// address runs.
    without_passkeys: bool,
}

/// What the authentication service is built from besides its storage and
/// shared cache.
pub struct AuthOptions {
    pub opaque_router: Arc<OpaqueRouter>,
    pub jwt: Arc<JwtService>,
    pub oauth2: Arc<OAuth2Server>,
    /// The relying party; None serves no passkeys.
    pub webauthn: Option<Arc<WebAuthnServer>>,
    pub revocation_cache: Arc<RevocationCache>,
    pub feature_flags: FeatureFlagService,
    pub magic_link: Option<Arc<MagicLinkService>>,
    /// The ZKPP verifiers (one per history-domain count) and configuration;
    /// None or no verifier verifies no proof.
    pub zkpp: Option<(Vec<ZkppVerifier>, ZkppConfig)>,
    pub issuers: Arc<sid_authn::issuer::IssuerRegistry>,
    /// The installation organization.
    pub org: sid_core::models::OrgId,
    pub cascade: Arc<RevocationCascadeService>,
    /// The security policy; None keeps the CE default.
    pub security_policy: Option<sid_core::models::SecurityPolicy>,
    /// The history evaluator's store, co-located as CE runs it.
    pub history_keys: Arc<dyn sid_plugin::history_keys::HistoryKeyStore>,
    /// This authority's browser-session cookie; None keeps the default.
    pub browser_cookie: Option<sid_authn::browser_session::BrowserCookie>,
    /// Configure no browser sign-in page ([`SIGN_IN_PAGE`] otherwise).
    pub without_sign_in_page: bool,
    /// The host's login policy source; None keeps the fixed requirements of
    /// `security_policy`.
    pub login_policy: Option<Arc<dyn sid_authn::login_policy::LoginPolicySource>>,
}

/// The authentication service over `storage` and `cache`, as a server start
/// builds it.
pub fn auth_service(
    storage: Arc<dyn StorageBackend>,
    cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    options: AuthOptions,
) -> Arc<AuthServiceImpl> {
    auth_service_keyed(storage, cache, options, true)
}

/// As [`auth_service`], while the password proof keys are still being
/// generated: every password operation is refused as unavailable.
#[allow(dead_code)]
pub fn auth_service_awaiting_keys(
    storage: Arc<dyn StorageBackend>,
    cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    options: AuthOptions,
) -> Arc<AuthServiceImpl> {
    auth_service_keyed(storage, cache, options, false)
}

fn auth_service_keyed(
    storage: Arc<dyn StorageBackend>,
    cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    options: AuthOptions,
    keys_ready: bool,
) -> Arc<AuthServiceImpl> {
    Arc::new(build_auth_service(storage, cache, options, keys_ready))
}

/// The authentication service over `storage` and `cache`, with the CE
/// defaults, verifying the admissions of other organizations' federation
/// sites with `identities`, as a server that registers sites builds it.
#[allow(dead_code)]
pub fn auth_service_with_sites(
    storage: Arc<dyn StorageBackend>,
    cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    identities: Arc<dyn sid_fed::recipient::PresentedIdentities>,
) -> Arc<AuthServiceImpl> {
    let options = default_auth_options(storage.clone(), None, None, test_revocation());
    Arc::new(build_auth_service(storage, cache, options, true).with_site_evidence(identities))
}

/// The authentication service over `storage` and `cache`, with the CE
/// defaults, whose passkey ceremonies run at its sign-in page's own origin,
/// as a browser needs them.
#[allow(dead_code)]
pub fn auth_service_with_passkeys_at_its_page(
    storage: Arc<dyn StorageBackend>,
    cache: Arc<dyn sid_plugin::cache::CacheBackend>,
) -> Arc<AuthServiceImpl> {
    let mut options = default_auth_options(storage.clone(), None, None, test_revocation());
    options.webauthn = Some(Arc::new(
        WebAuthnServer::new(
            "sid.example.com",
            &Url::parse(SIGN_IN_ORIGIN).unwrap(),
            storage.clone(),
            test_key_manager(),
        )
        .expect("WebAuthn creation failed"),
    ));
    auth_service(storage, cache, options)
}

fn build_auth_service(
    storage: Arc<dyn StorageBackend>,
    cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    options: AuthOptions,
    keys_ready: bool,
) -> AuthServiceImpl {
    let AuthOptions {
        opaque_router,
        jwt,
        oauth2,
        webauthn,
        revocation_cache,
        feature_flags,
        magic_link,
        zkpp,
        issuers,
        org,
        cascade,
        security_policy,
        history_keys,
        browser_cookie,
        without_sign_in_page,
        login_policy,
    } = options;
    // Registration, change and reset run their OPAQUE on the ZKPP server
    // whether or not proofs are verified, as a server start builds it:
    // without a verifier every password installs policy-unverified.
    let (verifiers, config) = match zkpp {
        Some((verifiers, config)) => (verifiers, config),
        None => (
            vec![],
            ZkppConfig {
                require_proof: false,
                policy_version: 1,
            },
        ),
    };
    let zkpp =
        Arc::new(ZkppOpaqueServer::new(&opaque_router, verifiers, config).expect("ZKPP server"));
    let opaque_zkpp: Arc<arc_swap::ArcSwap<Option<Arc<ZkppOpaqueServer>>>> =
        Arc::new(arc_swap::ArcSwap::from_pointee(keys_ready.then_some(zkpp)));

    let otp_service = Arc::new(sid_authn::otp::OtpService::new(
        storage.clone(),
        sid_authn::otp::CodeDelivery {
            keys: test_key_manager(),
        },
    ));
    let pages = action_pages(storage.clone());
    let resets = sid::password::ResetLinks {
        sessions: Arc::new(sid_authn::password_reset::PasswordResetService::new(
            storage.clone(),
            test_key_manager(),
        )),
        pages: pages.clone(),
        mail: test_mail_settings(storage.clone()),
    };
    let service = AuthServiceImpl::new(
        storage.clone(),
        oauth2,
        webauthn,
        Some(jwt.clone()),
        jwt.shared_verifier(),
        opaque_router,
        opaque_zkpp,
        revocation_cache,
        feature_flags,
        magic_link,
        otp_service,
        issuers,
        org,
        "https://sid.example.com".to_string(),
        // A 4-bit proof of work, so a test solves a challenge in a few hashes.
        Arc::new(sid_authn::captcha::SidPowProvider::new([0u8; 32], 4, 300)),
        cache.clone(),
        Arc::new(sid_authn::ip_intelligence::IpIntelligenceAggregator::new(
            vec![],
            cache,
            std::time::Duration::from_secs(60),
        )),
        Arc::new(sid_authn::geoip::GeoIpChain::empty()),
        test_key_manager(),
        cascade,
        Arc::new(sid_authz::CeAuthzEngine::new(storage)),
        sid_authn::password_operation::PasswordHistoryAuthority::InProcess {
            store: history_keys,
            history_keys: test_key_manager(),
        },
    )
    .with_browser_cookie(browser_cookie.unwrap_or_default())
    .with_host_continuations(vec![HOST_PAGE])
    .with_action_pages(pages)
    .with_password_resets(resets);
    let service = if without_sign_in_page {
        service
    } else {
        service.with_sign_in_page(&url::Url::parse(SIGN_IN_PAGE).unwrap())
    };
    let service = match security_policy {
        Some(policy) => service.with_security_policy(policy),
        None => service,
    };
    match login_policy {
        Some(source) => service.with_login_policy(source),
        None => service,
    }
}

/// The action pages of the test installations over `storage`, their own
/// account pages under `/account/` of their public URL.
#[allow(dead_code)]
pub fn action_pages(storage: Arc<dyn StorageBackend>) -> Arc<sid::action_pages::ActionPages> {
    let own = Url::parse("https://sid.example.com/").unwrap();
    let web = sid::web_settings::WebSettingsAdmin::new(storage.clone(), &own);
    Arc::new(sid::action_pages::ActionPages::new(
        storage,
        Arc::new(web),
        Some(sid::action_pages::OwnPages::Installation {
            mount: "/account/".to_owned(),
        }),
    ))
}

/// The test installations' own account page at `path`.
#[allow(dead_code)]
pub fn own_page(path: &str) -> sid_core::models::BoundPage {
    let page = format!("https://sid.example.com/account/{path}");
    sid_core::models::BoundPage::own(Url::parse(&page).unwrap())
}

/// The page the test installations' host registers for a sign-in to return
/// to, at each issuer: `<issuer>/host?r=<value>`.
#[allow(dead_code)]
pub const HOST_PAGE: sid_server::grpc::federated_entry_service::HostContinuation =
    sid_server::grpc::federated_entry_service::HostContinuation {
        path: "/host",
        parameter: "r",
    };

/// The console origin of the test installations: another host than their
/// sign-in page, as an administrator may place it.
#[allow(dead_code)]
pub const CONSOLE_ORIGIN: &str = "https://console.sid.example.com";

/// The test installations' console page, at [`CONSOLE_ORIGIN`].
#[allow(dead_code)]
pub struct TestConsole;

#[async_trait::async_trait]
impl sid_infra::authn::access::AdmittedOrigins for TestConsole {
    async fn admits(&self, origin: &str) -> bool {
        origin == CONSOLE_ORIGIN
    }
}

/// The authentication service over `storage` with the CE defaults, whose
/// host continues the first password of the accounts it assigns through
/// `enrollments`, from the sign-in page or its console.
#[allow(dead_code)]
pub fn auth_service_enrolling(
    storage: Arc<dyn StorageBackend>,
    enrollments: sid::first_factor::FirstFactorEnrollments,
) -> Arc<AuthServiceImpl> {
    let options = default_auth_options(storage.clone(), None, None, test_revocation());
    Arc::new(
        build_auth_service(
            storage,
            Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
            options,
            true,
        )
        .with_first_factor_enrollments(enrollments, Arc::new(TestConsole)),
    )
}

/// A host's admission of the local sign-in for one page origin only.
#[allow(dead_code)]
pub struct LocalSignInAt(pub &'static str);

#[async_trait::async_trait]
impl sid_authn::login_policy::LocalSignInAdmission for LocalSignInAt {
    async fn admits(
        &self,
        _issuer: &sid_core::models::OidcIssuer,
        page: &url::Origin,
    ) -> Result<bool, sid_authn::login_policy::LoginPolicyUnavailable> {
        Ok(page.ascii_serialization() == self.0)
    }
}

/// The authentication service over `storage` with the CE defaults and the
/// test sign-in page, whose host admits the local sign-in as `admission`
/// decides.
#[allow(dead_code)]
pub fn auth_service_admitting(
    storage: Arc<dyn StorageBackend>,
    admission: Arc<dyn sid_authn::login_policy::LocalSignInAdmission>,
) -> Arc<AuthServiceImpl> {
    let options = default_auth_options(storage.clone(), None, None, test_revocation());
    Arc::new(
        build_auth_service(
            storage,
            Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
            options,
            true,
        )
        .with_local_sign_in_admission(admission),
    )
}

/// As [`auth_service_admitting`], its console placed by `web`, offering the
/// federated entry of `connections` when given.
#[allow(dead_code)]
pub fn auth_service_with_console(
    storage: Arc<dyn StorageBackend>,
    admission: Arc<dyn sid_authn::login_policy::LocalSignInAdmission>,
    web: Arc<sid::web_settings::WebSettingsAdmin>,
    connections: Option<Arc<sid::entry_connections::EntryConnections>>,
) -> Arc<AuthServiceImpl> {
    let options = default_auth_options(storage.clone(), None, None, test_revocation());
    let service = build_auth_service(
        storage,
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
        options,
        true,
    )
    .with_local_sign_in_admission(admission)
    .with_console(web);
    Arc::new(match connections {
        Some(connections) => service.with_entry_connections(connections),
        None => service,
    })
}

/// The authentication service over `storage` and `cache` with the test
/// sign-in page, under `security_policy` (the CE default when None).
#[allow(dead_code)]
pub fn auth_service_over(
    storage: Arc<dyn StorageBackend>,
    cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    security_policy: Option<sid_core::models::SecurityPolicy>,
) -> Arc<AuthServiceImpl> {
    auth_service_under(storage, cache, security_policy, None)
}

/// As [`auth_service_over`], reading the login requirements from
/// `login_policy` when given.
#[allow(dead_code)]
pub fn auth_service_under(
    storage: Arc<dyn StorageBackend>,
    cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    security_policy: Option<sid_core::models::SecurityPolicy>,
    login_policy: Option<Arc<dyn sid_authn::login_policy::LoginPolicySource>>,
) -> Arc<AuthServiceImpl> {
    auth_service_revoking(
        storage,
        cache,
        security_policy,
        login_policy,
        test_revocation(),
    )
}

/// A shared cache that cannot be reached: every operation fails.
#[allow(dead_code)]
pub struct DownCache;

fn down() -> sid_plugin::cache::CacheError {
    sid_plugin::cache::CacheError::Connection("down".into())
}

#[async_trait::async_trait]
impl sid_plugin::cache::CacheBackend for DownCache {
    async fn get(&self, _: &str) -> sid_plugin::cache::CacheResult<Option<Vec<u8>>> {
        Err(down())
    }
    async fn set(
        &self,
        _: &str,
        _: &[u8],
        _: std::time::Duration,
    ) -> sid_plugin::cache::CacheResult<()> {
        Err(down())
    }
    async fn delete(&self, _: &str) -> sid_plugin::cache::CacheResult<()> {
        Err(down())
    }
    async fn take(&self, _: &str) -> sid_plugin::cache::CacheResult<Option<Vec<u8>>> {
        Err(down())
    }
    async fn publish(&self, _: &str, _: &[u8]) -> sid_plugin::cache::CacheResult<()> {
        Err(down())
    }
    async fn subscribe(
        &self,
        _: &str,
    ) -> sid_plugin::cache::CacheResult<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>> {
        Err(down())
    }
    async fn health_check(&self) -> sid_plugin::cache::CacheResult<()> {
        Err(down())
    }
}

/// A shared cache whose session revocations fail while `down` is set, every
/// other key served by the cache it wraps.
#[allow(dead_code)]
pub struct RevocationOutage {
    pub inner: Arc<dyn sid_plugin::cache::CacheBackend>,
    pub down: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl sid_plugin::cache::CacheBackend for RevocationOutage {
    async fn get(&self, key: &str) -> sid_plugin::cache::CacheResult<Option<Vec<u8>>> {
        self.inner.get(key).await
    }
    async fn set(
        &self,
        key: &str,
        value: &[u8],
        ttl: std::time::Duration,
    ) -> sid_plugin::cache::CacheResult<()> {
        if key.starts_with("sid:revoked:session:")
            && self.down.load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(sid_plugin::cache::CacheError::Connection("down".into()));
        }
        self.inner.set(key, value, ttl).await
    }
    async fn delete(&self, key: &str) -> sid_plugin::cache::CacheResult<()> {
        self.inner.delete(key).await
    }
    async fn take(&self, key: &str) -> sid_plugin::cache::CacheResult<Option<Vec<u8>>> {
        self.inner.take(key).await
    }
    async fn exists(&self, key: &str) -> sid_plugin::cache::CacheResult<bool> {
        self.inner.exists(key).await
    }
    async fn set_nx(
        &self,
        key: &str,
        value: &[u8],
        ttl: std::time::Duration,
    ) -> sid_plugin::cache::CacheResult<bool> {
        self.inner.set_nx(key, value, ttl).await
    }
    async fn incr(
        &self,
        key: &str,
        ttl: std::time::Duration,
    ) -> sid_plugin::cache::CacheResult<u64> {
        self.inner.incr(key, ttl).await
    }
    async fn publish(&self, channel: &str, message: &[u8]) -> sid_plugin::cache::CacheResult<()> {
        self.inner.publish(channel, message).await
    }
    async fn subscribe(
        &self,
        channel: &str,
    ) -> sid_plugin::cache::CacheResult<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>> {
        self.inner.subscribe(channel).await
    }
    async fn health_check(&self) -> sid_plugin::cache::CacheResult<()> {
        self.inner.health_check().await
    }
}

/// As [`auth_service_under`], revoking sessions through `revocation_cache`.
#[allow(dead_code)]
pub fn auth_service_revoking(
    storage: Arc<dyn StorageBackend>,
    cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    security_policy: Option<sid_core::models::SecurityPolicy>,
    login_policy: Option<Arc<dyn sid_authn::login_policy::LoginPolicySource>>,
    revocation_cache: Arc<RevocationCache>,
) -> Arc<AuthServiceImpl> {
    let options = default_auth_options(
        storage.clone(),
        security_policy,
        login_policy,
        revocation_cache,
    );
    auth_service(storage, cache, options)
}

/// The CE defaults of the authentication service over `storage`.
fn default_auth_options(
    storage: Arc<dyn StorageBackend>,
    security_policy: Option<sid_core::models::SecurityPolicy>,
    login_policy: Option<Arc<dyn sid_authn::login_policy::LoginPolicySource>>,
    revocation_cache: Arc<RevocationCache>,
) -> AuthOptions {
    let jwt = test_jwt();
    AuthOptions {
        opaque_router: test_opaque_router(),
        oauth2: Arc::new(OAuth2Server::new(*jwt.issuance())),
        jwt,
        webauthn: Some(test_webauthn(storage.clone())),
        revocation_cache: revocation_cache.clone(),
        feature_flags: FeatureFlagService::disabled(),
        magic_link: None,
        zkpp: None,
        issuers: Arc::new(sid_authn::issuer::IssuerRegistry::new(
            storage.clone(),
            test_key_manager(),
        )),
        org: test_org(),
        cascade: Arc::new(RevocationCascadeService::new(storage, revocation_cache)),
        security_policy,
        // Passwords are not set by these tests.
        history_keys: Arc::new(mock_storage::MockStorage::new()),
        browser_cookie: None,
        without_sign_in_page: false,
        login_policy,
    }
}

/// The authentication service over `storage` with the CE defaults, while
/// its password proof keys are still being generated.
#[allow(dead_code)]
pub fn auth_service_before_keys(storage: Arc<dyn StorageBackend>) -> Arc<AuthServiceImpl> {
    let jwt = test_jwt();
    let cache: Arc<dyn sid_plugin::cache::CacheBackend> =
        Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
    let revocation_cache = Arc::new(RevocationCache::new(
        std::time::Duration::from_secs(900),
        cache.clone(),
    ));
    auth_service_awaiting_keys(
        storage.clone(),
        cache,
        AuthOptions {
            opaque_router: test_opaque_router(),
            oauth2: Arc::new(OAuth2Server::new(*jwt.issuance())),
            jwt,
            webauthn: Some(test_webauthn(storage.clone())),
            revocation_cache: revocation_cache.clone(),
            feature_flags: FeatureFlagService::disabled(),
            magic_link: None,
            zkpp: None,
            issuers: Arc::new(sid_authn::issuer::IssuerRegistry::new(
                storage.clone(),
                test_key_manager(),
            )),
            org: test_org(),
            cascade: Arc::new(RevocationCascadeService::new(storage, revocation_cache)),
            security_policy: None,
            // No password is installed while the keys are generated.
            history_keys: Arc::new(mock_storage::MockStorage::new()),
            browser_cookie: None,
            without_sign_in_page: false,
            login_policy: None,
        },
    )
}

/// The browser sign-in page of every test server, on the issuer's site.
#[allow(dead_code)]
pub const SIGN_IN_PAGE: &str = "https://login.sid.example.com/sign-in";

/// Its origin, as a browser sends it in `Origin`.
#[allow(dead_code)]
pub const SIGN_IN_ORIGIN: &str = "https://login.sid.example.com";

/// Build all gRPC service implementations sharing the same storage.
pub struct TestServices {
    pub admin: AdminServiceImpl,
    /// Shared, as the server shares it with the OIDC provider endpoints.
    pub auth: Arc<AuthServiceImpl>,
    /// The password history evaluator, co-located as CE serves it.
    pub evaluator: sid_infra::authn::password_operation::PasswordHistoryEvaluatorImpl,
    /// Shared, so a test can also serve it over the network.
    pub identity: Arc<IdentityServiceImpl>,
    /// Shared, as the server shares it with the OIDC provider endpoints.
    pub project: Arc<ProjectServiceImpl>,
    #[allow(dead_code)]
    pub machine_user: sid_server::grpc::machine_user_service::MachineUserServiceImpl,
    #[allow(dead_code)]
    pub upstream: sid_server::grpc::upstream_service::UpstreamServiceImpl,
    pub flow_config: FlowConfigServiceImpl,
    pub flow_action: FlowActionServiceImpl,
    pub security: SecurityServiceImpl,
    pub account: sid_server::grpc::account_service::AccountServiceImpl,
    pub storage: Arc<dyn StorageBackend>,
    pub mock_storage: Arc<MockStorage>,
    /// The authorization service, with no configured verifier.
    #[allow(dead_code)]
    pub authz: Arc<sid_server::grpc::authz_service::AuthzServiceImpl>,
    #[allow(dead_code)]
    pub cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    pub jwt: Arc<JwtService>,
    pub event_bus: Arc<dyn sid_plugin::event_bus::EventBus>,
    #[allow(dead_code)]
    pub revocation_cache: Arc<RevocationCache>,
    /// A replica's subscription to the others' revocations, held as long as
    /// it serves; none for a single process.
    #[allow(dead_code)]
    revocation_listener: Option<Arc<sid_authn::revocation_cache::RevocationListener>>,
    #[allow(dead_code)]
    pub feature_flags: FeatureFlagService,
    /// The installation organization's OIDC issuer, provisioned as a server
    /// start provisions it.
    #[allow(dead_code)]
    pub issuer: sid_core::models::OidcIssuer,
    #[allow(dead_code)]
    pub issuers: Arc<sid_authn::issuer::IssuerRegistry>,
    #[allow(dead_code)]
    pub oidc_issuer: sid_server::grpc::oidc_issuer_service::OidcIssuerServiceImpl,
    /// The OPAQUE setup this installation runs under: a restart runs under
    /// it too, as a server start loads its stored setup.
    #[allow(dead_code)]
    opaque_router: Arc<OpaqueRouter>,
}

impl TestServices {
    pub fn new(storage: MockStorage) -> Self {
        Self::with_feature_flags(storage, FeatureFlagService::disabled())
    }

    /// TestServices with ZKPP accepting registrations without a proof and
    /// verifying none (no verifier, so no Halo2 keygen).
    pub fn with_zkpp_degraded(storage: MockStorage) -> Self {
        Self::with_zkpp_options(
            storage,
            vec![],
            ZkppConfig {
                require_proof: false,
                policy_version: 1,
            },
        )
    }

    /// TestServices whose ZKPP registration and password change verify with
    /// `verifier` under `config`.
    #[allow(dead_code)]
    pub fn with_zkpp(storage: MockStorage, verifier: ZkppVerifier, config: ZkppConfig) -> Self {
        Self::with_zkpp_options(storage, vec![verifier], config)
    }

    /// TestServices verifying operations with one or more history domains,
    /// one verifier per domain count, as a server start builds them.
    #[allow(dead_code)]
    pub fn with_zkpp_verifiers(
        storage: MockStorage,
        verifiers: Vec<ZkppVerifier>,
        config: ZkppConfig,
    ) -> Self {
        Self::with_zkpp_options(storage, verifiers, config)
    }

    fn with_zkpp_options(
        storage: MockStorage,
        verifiers: Vec<ZkppVerifier>,
        config: ZkppConfig,
    ) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: Some((verifiers, config)),
                magic_links: false,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: None,
                local_admission: None,
                without_passkeys: false,
            },
        )
    }

    /// As [`Self::with_zkpp`], under `policy` instead of the CE default.
    #[allow(dead_code)]
    pub fn with_zkpp_policy(
        storage: MockStorage,
        verifier: ZkppVerifier,
        config: ZkppConfig,
        policy: sid_core::models::SecurityPolicy,
    ) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: Some((vec![verifier], config)),
                magic_links: false,
                security_policy: Some(policy),
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: None,
                local_admission: None,
                without_passkeys: false,
            },
        )
    }

    /// TestServices whose authority names its browser-session cookie
    /// `cookie`, as an installation sharing its host with another authority
    /// configures it.
    #[allow(dead_code)]
    pub fn with_browser_cookie(
        storage: MockStorage,
        cookie: sid_authn::browser_session::BrowserCookie,
    ) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: false,
                security_policy: None,
                browser_cookie: Some(cookie),
                without_sign_in_page: false,
                login_policy: None,
                local_admission: None,
                without_passkeys: false,
            },
        )
    }

    /// TestServices whose host admits the local sign-in as `admission`
    /// decides when given.
    #[allow(dead_code)]
    pub fn admitting(
        storage: MockStorage,
        admission: Option<Arc<dyn sid_authn::login_policy::LocalSignInAdmission>>,
    ) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: false,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: None,
                local_admission: admission,
                without_passkeys: false,
            },
        )
    }

    /// TestServices whose deployment configures no browser sign-in page.
    #[allow(dead_code)]
    pub fn without_sign_in_page(storage: MockStorage) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: false,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: true,
                login_policy: None,
                local_admission: None,
                without_passkeys: false,
            },
        )
    }

    /// TestServices under the security policy `policy`.
    #[allow(dead_code)]
    pub fn with_security_policy(
        storage: MockStorage,
        policy: sid_core::models::SecurityPolicy,
    ) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: false,
                security_policy: Some(policy),
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: None,
                local_admission: None,
                without_passkeys: false,
            },
        )
    }

    /// TestServices reading the login requirements from `source`, as an
    /// installation whose host keeps its own login policy.
    #[allow(dead_code)]
    pub fn with_login_policy(
        storage: MockStorage,
        source: Arc<dyn sid_authn::login_policy::LoginPolicySource>,
    ) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: false,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: Some(source),
                local_admission: None,
                without_passkeys: false,
            },
        )
    }

    /// TestServices of an installation without a WebAuthn relying party,
    /// under `policy`, with magic links on.
    #[allow(dead_code)]
    pub fn without_passkeys(
        storage: MockStorage,
        policy: &sid_core::models::SecurityPolicy,
    ) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: true,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: Some(Arc::new(sid_authn::login_policy::FixedLoginPolicy::of(
                    policy,
                ))),
                local_admission: None,
                without_passkeys: true,
            },
        )
    }

    /// As [`Self::with_login_policy`], its host admitting the local sign-in
    /// as `admission` decides.
    #[allow(dead_code)]
    pub fn with_login_policy_admitting(
        storage: MockStorage,
        source: Arc<dyn sid_authn::login_policy::LoginPolicySource>,
        admission: Arc<dyn sid_authn::login_policy::LocalSignInAdmission>,
    ) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: false,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: Some(source),
                local_admission: Some(admission),
                without_passkeys: false,
            },
        )
    }

    /// TestServices with magic links enabled (they are off by default, as in production).
    pub fn with_magic_links(storage: MockStorage) -> Self {
        Self::with_options(
            storage,
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: true,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: None,
                local_admission: None,
                without_passkeys: false,
            },
        )
    }

    pub fn with_feature_flags(storage: MockStorage, feature_flags: FeatureFlagService) -> Self {
        Self::with_options(
            storage,
            feature_flags,
            Options {
                zkpp: None,
                magic_links: false,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: None,
                local_admission: None,
                without_passkeys: false,
            },
        )
    }

    /// TestServices over `cache` as the shared cache, for tests of a cache
    /// that fails.
    #[allow(dead_code)]
    pub fn with_cache(
        storage: MockStorage,
        cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    ) -> Self {
        Self::assemble(
            Arc::new(storage),
            cache,
            test_opaque_router(),
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: false,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy: None,
                local_admission: None,
                without_passkeys: false,
            },
        )
    }

    fn with_options(
        storage: MockStorage,
        feature_flags: FeatureFlagService,
        options: Options,
    ) -> Self {
        Self::assemble(
            Arc::new(storage),
            Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
            test_opaque_router(),
            feature_flags,
            options,
        )
    }

    /// Two replicas of the services over one database and one shared cache,
    /// each starting as a server process does, as a deployment behind a load
    /// balancer runs them.
    #[allow(dead_code)]
    pub async fn replicas(storage: MockStorage) -> (Self, Self) {
        let storage = Arc::new(storage);
        let cache: Arc<dyn sid_plugin::cache::CacheBackend> =
            Arc::new(sid_plugin::cache::InMemoryCacheBackend::new());
        let a = Self::replica(storage.clone(), cache.clone()).await;
        let b = Self::replica(storage, cache).await;
        (a, b)
    }

    /// Two replicas over one database, each with its own view of the shared
    /// cache: one may see it down while the other runs without it.
    #[allow(dead_code)]
    pub async fn replicas_seeing(
        storage: MockStorage,
        a: Arc<dyn sid_plugin::cache::CacheBackend>,
        b: Arc<dyn sid_plugin::cache::CacheBackend>,
    ) -> (Self, Self) {
        let storage = Arc::new(storage);
        let first = Self::replica(storage.clone(), a).await;
        let second = Self::replica(storage, b).await;
        (first, second)
    }

    /// Another replica over this one's database with `cache`, started now:
    /// a cache that restarted empty, or one this replica cannot reach.
    #[allow(dead_code)]
    pub async fn restarted_with(&self, cache: Arc<dyn sid_plugin::cache::CacheBackend>) -> Self {
        Self::replica_under(
            self.mock_storage.clone(),
            cache,
            None,
            self.opaque_router.clone(),
        )
        .await
    }

    /// [`Self::restarted_with`], deciding sign-ins under `login_policy` as
    /// this replica does.
    #[allow(dead_code)]
    pub async fn restarted_under(
        &self,
        cache: Arc<dyn sid_plugin::cache::CacheBackend>,
        login_policy: Arc<dyn sid_authn::login_policy::LoginPolicySource>,
    ) -> Self {
        Self::replica_under(
            self.mock_storage.clone(),
            cache,
            Some(login_policy),
            self.opaque_router.clone(),
        )
        .await
    }

    /// Another replica over this one's database and cache, started now: a
    /// restart, or a replica added later.
    #[allow(dead_code)]
    pub async fn restarted(&self) -> Self {
        Self::replica_under(
            self.mock_storage.clone(),
            self.cache.clone(),
            None,
            self.opaque_router.clone(),
        )
        .await
    }

    /// One replica starting over `storage` and `cache`: it loads the stored
    /// OPAQUE setup and applies the other replicas' revocations.
    async fn replica(
        storage: Arc<MockStorage>,
        cache: Arc<dyn sid_plugin::cache::CacheBackend>,
    ) -> Self {
        let opaque_router = stored_opaque_router(storage.as_ref()).await;
        Self::replica_under(storage, cache, None, opaque_router).await
    }

    /// A replica over `storage` running under `opaque_router`, the setup its
    /// installation runs under (a restart runs under the one it ran under),
    /// and under `login_policy` when given.
    async fn replica_under(
        storage: Arc<MockStorage>,
        cache: Arc<dyn sid_plugin::cache::CacheBackend>,
        login_policy: Option<Arc<dyn sid_authn::login_policy::LoginPolicySource>>,
        opaque_router: Arc<OpaqueRouter>,
    ) -> Self {
        let replica = Self::assemble(
            storage,
            cache,
            opaque_router,
            FeatureFlagService::disabled(),
            Options {
                zkpp: None,
                magic_links: false,
                security_policy: None,
                browser_cookie: None,
                without_sign_in_page: false,
                login_policy,
                local_admission: None,
                without_passkeys: false,
            },
        );
        let mut replica = replica;
        replica.revocation_listener = Some(Arc::new(replica.revocation_cache.listen().await));
        replica
    }

    fn assemble(
        mock_storage: Arc<MockStorage>,
        cache_backend: Arc<dyn sid_plugin::cache::CacheBackend>,
        opaque_router: Arc<OpaqueRouter>,
        feature_flags: FeatureFlagService,
        options: Options,
    ) -> Self {
        // Kept so a restart of this installation runs under the same setup.
        let installation_router = opaque_router.clone();
        let Options {
            zkpp,
            magic_links,
            security_policy,
            browser_cookie,
            without_sign_in_page,
            login_policy,
            local_admission,
            without_passkeys,
        } = options;
        let storage: Arc<dyn StorageBackend> = mock_storage.clone();
        // A scoped (`/i/<handle>`) issuer of the installation, the form of a
        // hosted organization's or recipient's issuer; a store that already
        // holds one, such as a root-addressed base issuer a test provisioned,
        // or a replica over the same store, reads the stored one back.
        let issuer = futures::executor::block_on(sid_authn::issuer::ensure_local_issuer(
            storage.as_ref(),
            test_key_manager().as_ref(),
            &url::Url::parse("https://sid.example.com").unwrap(),
            test_org(),
        ))
        .expect("installation issuer");
        // The issuer's UserInfo resource, as a server start provisions it; the
        // clients the test stored sign in with it as their token target.
        let userinfo = futures::executor::block_on(sid_authn::issuer::ensure_userinfo_resource(
            storage.as_ref(),
            &issuer,
        ))
        .expect("UserInfo resource");
        mock_storage.open_to_every_client(&userinfo);
        futures::executor::block_on(sid_authz::builtin::ensure_token_inspector_role(
            storage.as_ref(),
        ))
        .expect("token inspector role");
        futures::executor::block_on(sid_authz::builtin::ensure_scim_provisioner_role(
            storage.as_ref(),
        ))
        .expect("SCIM provisioner role");
        futures::executor::block_on(sid_authz::builtin::ensure_permission_checker_role(
            storage.as_ref(),
        ))
        .expect("permission checker role");
        futures::executor::block_on(sid_authz::builtin::ensure_invite_issuer_role(
            storage.as_ref(),
        ))
        .expect("invite issuer role");
        // Told its base issuer, as the installation's open tells it.
        let issuers = Arc::new(
            sid_authn::issuer::IssuerRegistry::new(storage.clone(), test_key_manager())
                .with_base_issuer(&issuer),
        );
        // The services accept the account API's tokens, as a server does.
        let account_api =
            futures::executor::block_on(sid_authn::account_api::AccountApiVerifier::new(
                issuers.clone(),
                issuer.clone(),
                sid_authn::system_integration::account_api_indicator("https://sid.example.com")
                    .unwrap(),
                storage.clone(),
            ))
            .expect("account API verifier");
        let jwt = Arc::new(test_jwt_service().with_account_api(Arc::new(account_api)));
        let oauth2 = Arc::new(OAuth2Server::new(*jwt.issuance()));
        let webauthn = (!without_passkeys).then(|| test_webauthn(storage.clone()));
        let revocation_cache = Arc::new(RevocationCache::recorded_in(
            std::time::Duration::from_secs(900),
            cache_backend.clone(),
            storage.clone(),
        ));
        let magic_link = magic_links
            .then(|| Arc::new(MagicLinkService::new(storage.clone(), test_key_manager())));
        let event_bus: Arc<dyn sid_plugin::event_bus::EventBus> =
            Arc::new(InProcessEventBus::new());
        let cascade_service = Arc::new(RevocationCascadeService::new(
            storage.clone(),
            revocation_cache.clone(),
        ));
        let closure_service = Arc::new(AccountClosureService::new(
            storage.clone(),
            cascade_service.clone(),
        ));
        let data_export = Arc::new(DataExportService::new(storage.clone()));
        let identity_security_policy = security_policy.clone();
        let identity_login_policy = login_policy.clone();

        let auth = build_auth_service(
            storage.clone(),
            cache_backend.clone(),
            AuthOptions {
                opaque_router,
                jwt: jwt.clone(),
                oauth2,
                webauthn,
                revocation_cache: revocation_cache.clone(),
                feature_flags: feature_flags.clone(),
                magic_link,
                zkpp,
                issuers: issuers.clone(),
                org: test_org(),
                cascade: cascade_service.clone(),
                security_policy,
                history_keys: mock_storage.clone(),
                browser_cookie: Some(browser_cookie.unwrap_or_else(|| {
                    sid_authn::browser_session::BrowserCookie::for_issuer(&issuer.handle)
                })),
                without_sign_in_page,
                login_policy,
            },
            true,
        );
        let auth = Arc::new(match local_admission {
            Some(admission) => auth.with_local_sign_in_admission(admission),
            None => auth,
        });

        let tokens = jwt.shared_verifier();
        let identity = IdentityServiceImpl::new(
            storage.clone(),
            tokens.clone(),
            revocation_cache.clone(),
            feature_flags.clone(),
            cascade_service.clone(),
            closure_service,
            data_export,
        )
        .serving_passkeys(!without_passkeys);
        // The same policy the sign-ins of these services follow.
        let identity = match identity_security_policy {
            Some(policy) => identity.with_security_policy(policy),
            None => identity,
        };
        let identity = Arc::new(match identity_login_policy {
            Some(source) => identity.with_login_policy(source),
            None => identity,
        });

        let project = Arc::new(ProjectServiceImpl::new(
            storage.clone(),
            tokens.clone(),
            revocation_cache.clone(),
            issuer.clone(),
            issuers.clone(),
            // This harness verifies no federation evidence; registering a
            // federation site is covered where a recipient is set up.
            None,
        ));
        let admin = AdminServiceImpl::new(
            storage.clone(),
            tokens.clone(),
            revocation_cache.clone(),
            cascade_service,
            auth.clone(),
        );
        let flow_config =
            FlowConfigServiceImpl::new(storage.clone(), tokens.clone(), revocation_cache.clone());
        let flow_action =
            FlowActionServiceImpl::new(storage.clone(), tokens.clone(), revocation_cache.clone());
        let audit_log: Arc<dyn AuditLog> = Arc::new(NoOpAuditLog);
        let no_cache: Arc<dyn sid_plugin::cache::CacheBackend> = Arc::new(NoCacheBackend);
        let security = SecurityServiceImpl::new(
            storage.clone(),
            tokens.clone(),
            revocation_cache.clone(),
            audit_log,
            no_cache,
        );
        let account = sid_server::grpc::account_service::AccountServiceImpl::new(
            storage.clone(),
            Arc::new(sid_authn::otp::OtpService::new(
                storage.clone(),
                sid_authn::otp::CodeDelivery {
                    keys: test_key_manager(),
                },
            )),
            tokens.clone(),
            revocation_cache.clone(),
        );
        // The authorization service as a server composes it, without a
        // configured verifier: no proof admission is trusted until a test
        // configures one.
        let authz = Arc::new(sid_server::grpc::authz_service::AuthzServiceImpl::new(
            Arc::new(sid_authz::CeAuthzEngine::new(storage.clone())),
            storage.clone(),
            sid_authz::cedar::CedarService::new(),
            tokens.clone(),
            revocation_cache.clone(),
            RecordingAuditLog::shared(),
        ));
        let oidc_issuer = sid_server::grpc::oidc_issuer_service::OidcIssuerServiceImpl::new(
            issuers.clone(),
            storage.clone(),
            authz.clone(),
        );
        let evaluator = auth
            .history_evaluator()
            .expect("the test server co-locates the history evaluator");
        let machine_user = sid_server::grpc::machine_user_service::MachineUserServiceImpl::new(
            storage.clone(),
            tokens.clone(),
            revocation_cache.clone(),
            test_org(),
        );
        let upstream = sid_server::grpc::upstream_service::UpstreamServiceImpl::new(
            storage.clone(),
            test_key_manager(),
            tokens,
            revocation_cache.clone(),
            auth.clone(),
        );

        Self {
            admin,
            auth,
            evaluator,
            identity,
            project,
            machine_user,
            upstream,
            flow_config,
            flow_action,
            security,
            account,
            storage,
            mock_storage,
            authz,
            cache: cache_backend,
            jwt,
            event_bus,
            revocation_cache,
            revocation_listener: None,
            feature_flags,
            issuer,
            oidc_issuer,
            issuers,
            opaque_router: installation_router,
        }
    }

    /// Publish the events committed mutations owe, as the work runner does:
    /// owed contestation checks run first (they owe events of their own),
    /// then every event reaches subscribers through its durable relay work.
    pub async fn relay_events(&self) {
        use sid_authn::work_runner::WorkHandler;

        let contest =
            sid_authn::principal_contest::PrincipalContestHandler::new(self.storage.clone());
        // No required receivers: the tests observe the published history.
        let relay = sid_authn::event_relay::EventRelayHandler::new(
            self.event_bus.clone(),
            self.storage.clone(),
            Vec::new(),
        );
        let handlers: [&dyn WorkHandler; 2] = [&contest, &relay];
        for handler in handlers {
            self.run_owed(handler).await;
        }
    }

    /// Run every due item of `handler`'s kind once; each must succeed.
    async fn run_owed(&self, handler: &dyn sid_authn::work_runner::WorkHandler) {
        use sid_authn::work_runner::WorkOutcome;

        let claimed = self
            .storage
            .claim_work(
                std::slice::from_ref(handler.kind()),
                "test-runner",
                u32::MAX,
                std::time::Duration::from_secs(60),
            )
            .await
            .unwrap();
        for work in claimed {
            match handler.handle(&work).await {
                WorkOutcome::Done(result) => assert!(
                    self.storage
                        .complete_work(work.id, work.generation, result.as_deref())
                        .await
                        .unwrap()
                ),
                other => panic!("owed work {:?} failed: {other:?}", work.id),
            }
        }
    }
}
