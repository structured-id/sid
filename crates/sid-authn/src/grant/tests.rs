// SPDX-License-Identifier: AGPL-3.0-only
//! The grants of a serving authority that represents its stable user by
//! something other than a local `ProfileId`, with a grant store kept in
//! memory.

use std::sync::Mutex;

use jiff::{SignedDuration, Timestamp};
use sid_core::models::{
    ActorFence, AuthorizationCode, BrowserSecretHash, GrantAuthentication, IssuerId,
    MutationContext, ProtectedResource, RefreshToken, ResourceAccess, ResourceIndicator,
    ResourceState, SessionEnd,
};
use uuid::Uuid;

use super::*;
use crate::oauth2::compute_s256_challenge;

/// A grant is selected as every issuer selects it: a common grant before
/// any the composition serves, even when the composition claims its name;
/// a grant served by neither is `unsupported_grant_type`. Bug prevented:
/// issuers that disagree on which grant a request names.
#[test]
fn a_common_grant_is_selected_before_a_served_one() {
    assert_eq!(
        select_grant("authorization_code", |_| Some("served")),
        Ok(TokenGrant::Common(GrantType::AuthorizationCode))
    );
    assert_eq!(
        select_grant("refresh_token", |_| None::<()>),
        Ok(TokenGrant::Common(GrantType::RefreshToken))
    );
    assert_eq!(
        select_grant("client_credentials", |named| (named
            == "client_credentials")
            .then_some("served")),
        Ok(TokenGrant::Served("served"))
    );
    assert_eq!(
        select_grant("password", |_| None::<()>),
        Err(TokenError::UnsupportedGrantType)
    );
}

/// A token request is decided in one order at every issuer: an unsupported
/// grant is refused before the client's credentials are read, whatever they
/// are; a supported grant with unreadable credentials is refused as the
/// client, before any grant runs; a readable one reaches the grant with that
/// client. Bug prevented: hosts that each assembled the sequence answered
/// the same request differently.
#[tokio::test]
async fn a_token_request_is_decided_in_one_order() {
    use crate::client_auth::{ClientAuthentication, ClientRefusal};
    let unread = std::cell::Cell::new(true);
    let unsupported = token::<(), (), (), _>(
        "password",
        |_| None,
        || {
            unread.set(false);
            Err(ClientRefusal::Malformed)
        },
        |_, _| async { Ok(()) },
    )
    .await;
    assert!(matches!(
        unsupported,
        Err(GrantFailure::Refused(TokenError::UnsupportedGrantType, _))
    ));
    assert!(unread.get(), "an unsupported grant reads no credentials");

    let ran = std::cell::Cell::new(false);
    let unauthenticated = token::<(), (), (), _>(
        "refresh_token",
        |_| None,
        || Err(ClientRefusal::Malformed),
        |_, _| async {
            ran.set(true);
            Ok(())
        },
    )
    .await;
    assert!(matches!(
        unauthenticated,
        Err(GrantFailure::Client(ClientRefusal::Malformed))
    ));
    assert!(!ran.get(), "no grant runs for an unauthenticated client");

    let issued = token::<&str, String, (), _>(
        "client_credentials",
        |named| (named == "client_credentials").then_some("served"),
        || {
            Ok(ClientAuthentication::None {
                client_id: "app".into(),
            })
        },
        |grant, auth| async move {
            assert_eq!(grant, TokenGrant::Served("served"));
            Ok(auth.client_id().to_owned())
        },
    )
    .await;
    assert_eq!(issued.ok().as_deref(), Some("app"));
}

const ORDERS: &str = "https://resources.example/orders";
const REDIRECT: &str = "https://cabinet.example/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// Another authority's representation of its stable user: not a local
/// `ProfileId`, and not `Copy`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Account(u64);

impl Display for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "account-{}", self.0)
    }
}

#[derive(Default)]
struct Grants {
    codes: Vec<AuthorizationCode<Account>>,
    sessions: Vec<Session<Account>>,
    refresh: Vec<RefreshToken<Account>>,
}

/// The grant store of a host whose accounts are [`Account`]s, with the
/// epoch of the login policy it commits under.
#[derive(Default)]
struct MemoryGrants(Mutex<Grants>, std::sync::atomic::AtomicI64);

impl MemoryGrants {
    fn with<T>(&self, f: impl FnOnce(&mut Grants) -> T) -> T {
        f(&mut self.0.lock().expect("grant state"))
    }

    /// Refuse a mutation decided under a login policy written over since.
    fn check(&self, ctx: &MutationContext) -> sid_core::Result<()> {
        match ctx.fence {
            Some(ActorFence::LoginPolicy { epoch })
                if epoch != self.1.load(std::sync::atomic::Ordering::SeqCst) =>
            {
                Err(sid_core::Error::Fenced("the login policy changed".into()))
            }
            _ => Ok(()),
        }
    }
}

#[async_trait]
impl GrantStore for MemoryGrants {
    type Owner = Account;

    async fn create_session_atomic(
        &self,
        session: &Session<Account>,
        _max_sessions: u32,
        _proved_by: Option<sid_core::models::SignInProof<'_>>,
        _ctx: MutationContext,
    ) -> sid_core::Result<Vec<SessionId>> {
        self.with(|g| g.sessions.push(session.clone()));
        Ok(vec![])
    }

    async fn complete_pending_session(
        &self,
        pending: SessionId,
        _end: &sid_core::models::SessionEnd,
        session: &Session<Account>,
        _max_sessions: u32,
        _proved_by: Option<sid_core::models::SignInProof<'_>>,
        binds: Option<&sid_core::models::Credential<Account>>,
        _ctx: MutationContext,
    ) -> sid_core::Result<Vec<SessionId>> {
        // This store keeps no credentials: it refuses one, never drops it.
        if binds.is_some() {
            return Err(sid_core::Error::Fenced("no credential store here".into()));
        }
        self.with(|g| {
            let before = g.sessions.len();
            g.sessions.retain(|s| s.id != pending);
            if g.sessions.len() == before {
                return Err(sid_core::Error::Fenced(
                    "the pending sign-in has ended".into(),
                ));
            }
            g.sessions.push(session.clone());
            Ok(vec![pending])
        })
    }

    async fn get_session(&self, id: SessionId) -> sid_core::Result<Option<Session<Account>>> {
        Ok(self.with(|g| g.sessions.iter().find(|s| s.id == id).cloned()))
    }

    async fn get_session_by_browser_secret(
        &self,
        _hash: &BrowserSecretHash,
    ) -> sid_core::Result<Option<Session<Account>>> {
        Ok(None)
    }

    async fn list_sessions(&self, owner: &Account) -> sid_core::Result<Vec<Session<Account>>> {
        Ok(self.with(|g| {
            g.sessions
                .iter()
                .rev()
                .filter(|s| &s.profile_id == owner)
                .cloned()
                .collect()
        }))
    }

    async fn touch_session(&self, _id: SessionId, _at: Timestamp) -> sid_core::Result<()> {
        Ok(())
    }

    async fn report_application_session(
        &self,
        _report: &sid_core::models::ApplicationSessionReport,
        _ctx: MutationContext,
    ) -> sid_core::Result<sid_core::models::ReportOutcome> {
        unimplemented!("the grant engine's tests report no application sessions")
    }

    async fn list_application_sessions(
        &self,
        _owner: &Account,
    ) -> sid_core::Result<Vec<sid_core::models::ReportedApplicationSession<Account>>> {
        unimplemented!("the grant engine's tests report no application sessions")
    }

    async fn delete_session(
        &self,
        id: SessionId,
        _end: &SessionEnd,
        _ctx: MutationContext,
    ) -> sid_core::Result<Vec<SessionId>> {
        Ok(self.with(|g| {
            let ended: Vec<SessionId> = g
                .sessions
                .iter()
                .filter(|s| s.id == id || s.authenticated_by == Some(id))
                .map(|s| s.id)
                .collect();
            g.sessions.retain(|s| !ended.contains(&s.id));
            g.refresh.retain(|t| !ended.contains(&t.session_id));
            ended
        }))
    }

    async fn get_refresh_token_by_hash(
        &self,
        token_hash: &[u8],
    ) -> sid_core::Result<Option<RefreshToken<Account>>> {
        Ok(self.with(|g| {
            g.refresh
                .iter()
                .find(|t| t.token_hash == token_hash)
                .cloned()
        }))
    }

    async fn revoke_refresh_tokens_by_session(
        &self,
        session_id: SessionId,
        _ctx: MutationContext,
    ) -> sid_core::Result<u64> {
        Ok(self.with(|g| revoke(&mut g.refresh, |t| t.session_id == session_id)))
    }

    async fn revoke_refresh_tokens_by_family(
        &self,
        family_id: Uuid,
        _ctx: MutationContext,
    ) -> sid_core::Result<u64> {
        Ok(self.with(|g| revoke(&mut g.refresh, |t| t.family_id == family_id)))
    }

    async fn rotate_refresh_token(
        &self,
        old_id: Uuid,
        new: &RefreshToken<Account>,
        grace_expires_at: Timestamp,
        ctx: MutationContext,
    ) -> sid_core::Result<bool> {
        self.check(&ctx)?;
        Ok(self.with(|g| {
            let Some(old) = g.refresh.iter_mut().find(|t| t.id == old_id) else {
                return false;
            };
            if old.revoked && !old.is_within_grace_window() {
                return false;
            }
            old.revoked = true;
            old.replaced_by = Some(new.id);
            old.grace_expires_at.get_or_insert(grace_expires_at);
            g.refresh.push(new.clone());
            true
        }))
    }

    async fn create_auth_code(
        &self,
        code: &AuthorizationCode<Account>,
        _ctx: MutationContext,
    ) -> sid_core::Result<()> {
        self.with(|g| g.codes.push(code.clone()));
        Ok(())
    }

    async fn get_auth_code_by_hash(
        &self,
        code_hash: &[u8],
    ) -> sid_core::Result<Option<AuthorizationCode<Account>>> {
        Ok(self.with(|g| g.codes.iter().find(|c| c.code_hash == code_hash).cloned()))
    }

    async fn redeem_auth_code(
        &self,
        code_hash: &[u8],
        session: &Session<Account>,
        refresh_token: &RefreshToken<Account>,
        ctx: MutationContext,
    ) -> sid_core::Result<AuthCodeRedemption> {
        self.check(&ctx)?;
        Ok(self.with(|g| {
            let code = g
                .codes
                .iter_mut()
                .find(|c| c.code_hash == code_hash)
                .expect("redeemed code exists");
            if code.used {
                return AuthCodeRedemption::AlreadyRedeemed {
                    session_id: code.session_id,
                };
            }
            code.used = true;
            code.session_id = Some(session.id);
            g.sessions.push(session.clone());
            g.refresh.push(refresh_token.clone());
            AuthCodeRedemption::Redeemed
        }))
    }
}

/// Revoke the tokens `matches` selects, grace windows included.
fn revoke(
    tokens: &mut [RefreshToken<Account>],
    matches: impl Fn(&RefreshToken<Account>) -> bool,
) -> u64 {
    let mut count = 0;
    for token in tokens.iter_mut().filter(|t| matches(t)) {
        token.revoked = true;
        token.grace_expires_at = None;
        count += 1;
    }
    count
}

fn client() -> OAuth2Client {
    use sid_core::models::*;
    OAuth2Client {
        client_id: "cabinet".into(),
        project_id: ProjectId::SYSTEM,
        application_id: ApplicationId::generate(),
        default_resource: None,
        application_type: ApplicationType::Web,
        client_secret_hash: None,
        jwks: None,
        participant_admission: None,
        redirect_uris: vec![REDIRECT.into()],
        allowed_scopes: vec!["account".into()],
        grant_types: vec!["authorization_code".into(), "refresh_token".into()],
        client_name: "Cabinet".into(),
        logo_uri: None,
        active: true,
        token_endpoint_auth_method: TokenEndpointAuthMethod::PrivateKeyJwt,
        response_types: vec!["code".into()],
        subject_type: SubjectType::Public,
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
        org_id: None,
        revision: 0,
        created_at: Timestamp::now(),
    }
}

fn target(client: &OAuth2Client) -> Target {
    target_with(client, crate::jwt::UserGrant::Delegated)
}

/// The cabinet's resource target, granted to users as `grant`.
fn target_with(client: &OAuth2Client, grant: crate::jwt::UserGrant) -> Target {
    let resource = ProtectedResource {
        id: ResourceId::generate(),
        application_id: None,
        issuer_id: IssuerId::generate(),
        indicator: ResourceIndicator::parse(ORDERS).unwrap(),
        scopes: vec!["account".into()],
        state: ResourceState::Active,
        revision: 0,
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    };
    let access = ResourceAccess {
        client_id: client.client_id.clone(),
        resource_id: resource.id,
        scopes: vec!["account".into()],
        created_at: Timestamp::now(),
    };
    Target::from_parts(resource, access, grant)
}

/// A host of [`Account`]s answering one request.
struct Host {
    grants: MemoryGrants,
    oauth2: OAuth2Server,
    issuers: crate::issuer::IssuerRegistry,
    issuer: OidcIssuer,
    client: OAuth2Client,
    target: Target,
    /// Accounts that no longer exist.
    gone: Vec<Account>,
    /// Sessions ended as compromised, with the replay that ended them.
    ended: Mutex<Vec<(SessionId, &'static str)>>,
    /// The DPoP key the request proves, if any.
    proof: Mutex<Option<DPopBinding>>,
    /// Whether the login requirements still admit a grant's authentication.
    admitted: std::sync::atomic::AtomicBool,
    /// How far the host's subject mapping moved since the first issuance: a
    /// changed registration or a removed binding gives another subject.
    remapped: std::sync::atomic::AtomicU64,
    /// Every subject the host allocated for a first issuance.
    allocated: Mutex<Vec<uuid::Uuid>>,
    /// The grants the client's current registration allows, read at every
    /// request as the host's authoritative record.
    grant_types: Mutex<Vec<String>>,
}

impl Host {
    async fn new() -> Self {
        let (issuers, issuer) = crate::test_support::installation_issuer().await;
        let client = client();
        let target = target(&client);
        Self {
            grants: MemoryGrants::default(),
            oauth2: OAuth2Server::new(crate::jwt::TokenIssuance::default()),
            issuers,
            issuer,
            client,
            target,
            gone: vec![],
            ended: Mutex::new(vec![]),
            proof: Mutex::new(None),
            admitted: std::sync::atomic::AtomicBool::new(true),
            remapped: std::sync::atomic::AtomicU64::new(0),
            allocated: Mutex::new(vec![]),
            grant_types: Mutex::new(vec!["authorization_code".into(), "refresh_token".into()]),
        }
    }

    /// The client's registration allows `grants` from now on.
    fn allowing(&self, grants: &[&str]) {
        *self.grant_types.lock().unwrap() = grants.iter().map(|g| (*g).to_owned()).collect();
    }

    /// The subject the host's mapping gives `account` now.
    fn current_subject(&self, account: &Account) -> uuid::Uuid {
        let moved = self.remapped.load(std::sync::atomic::Ordering::SeqCst);
        uuid::Uuid::from_u128(subject_of(account).as_u128() + (u128::from(moved) << 32))
    }

    /// The requests that follow prove the DPoP key `jkt`, or none.
    fn proving(&self, jkt: Option<&str>) {
        *self.proof.lock().unwrap() = jkt.map(DPopBinding::new);
    }

    /// A code `account` authorized for the cabinet, issued as an
    /// authorization endpoint issues it; returns the raw code.
    fn authorize(&self, account: Account) -> String {
        let request = self
            .oauth2
            .validate_authorize_request(
                &self.client,
                &crate::oauth2::AuthorizeRequest {
                    client_id: self.client.client_id.clone(),
                    redirect_uri: REDIRECT.into(),
                    response_type: "code".into(),
                    scope: Some("account".into()),
                    state: Some("state".into()),
                    code_challenge: Some(compute_s256_challenge(VERIFIER)),
                    code_challenge_method: Some("S256".into()),
                    nonce: None,
                },
            )
            .expect("a valid authorization request");
        let (raw, code) = self
            .oauth2
            .generate_auth_code(
                account,
                &request,
                self.target.resource_id(),
                GrantAuthentication {
                    session: SessionId::generate(),
                    authenticated_at: Timestamp::now(),
                    amr: vec!["pwd".into()],
                    assurance_level: sid_core::models::AuthLevel::Basic,
                    elevation: None,
                    external_sign_in: None,
                },
            )
            .expect("a code");
        self.grants.with(|g| g.codes.push(code));
        raw
    }

    fn ended(&self) -> Vec<(SessionId, &'static str)> {
        self.ended.lock().unwrap().clone()
    }
}

#[async_trait]
impl GrantHost for Host {
    type Owner = Account;
    type Account = Account;
    type Error = &'static str;

    fn store(&self) -> &dyn GrantStore<Owner = Account> {
        &self.grants
    }

    fn oauth2(&self) -> &OAuth2Server {
        &self.oauth2
    }

    async fn client(&self) -> Result<(OAuth2Client, OidcIssuer), &'static str> {
        let mut client = self.client.clone();
        client.grant_types = self.grant_types.lock().unwrap().clone();
        Ok((client, self.issuer.clone()))
    }

    async fn resume_target(
        &self,
        _issuer: &OidcIssuer,
        _client: &OAuth2Client,
        bound: ResourceId,
    ) -> Result<Target, &'static str> {
        if bound == self.target.resource_id() {
            Ok(self.target.clone())
        } else {
            Err("another resource")
        }
    }

    /// The request's proof as the test set it, admitted by `policy` as the
    /// shared validator admits it: by whether one was sent.
    async fn proof(
        &self,
        policy: &sid_core::models::DpopPolicy,
    ) -> Result<Option<DPopBinding>, &'static str> {
        let proof = self.proof.lock().unwrap().clone();
        policy
            .admits(proof.is_some())
            .map_err(|_| "the DPoP policy refuses the request")?;
        Ok(proof)
    }

    async fn account(&self, owner: &Account) -> Result<Option<Account>, &'static str> {
        Ok((!self.gone.contains(owner)).then(|| owner.clone()))
    }

    async fn claims(
        &self,
        account: &Account,
        _issuer: &OidcIssuer,
        _client: &OAuth2Client,
        _target: &Target,
        _scopes: &[String],
        session: &Session<Account>,
    ) -> Result<AccountClaims, &'static str> {
        let sub = self.current_subject(account);
        match session.issued {
            // A first issuance allocates the subject.
            None => self.allocated.lock().unwrap().push(sub),
            // A continued session's subject must still stand; nothing is
            // allocated for it.
            Some(issued) if issued.sub == sub => {}
            Some(_) => return Err("the session's subject no longer stands"),
        }
        Ok(AccountClaims {
            sub: sub.to_string(),
            roles: vec![],
            id_token: None,
            custom_claims: None,
        })
    }

    async fn admit(
        &self,
        _issuer: &OidcIssuer,
        _client: &OAuth2Client,
        _target: &Target,
        _session: &Session<Account>,
    ) -> Result<Option<ActorFence>, &'static str> {
        if self.admitted.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(Some(ActorFence::LoginPolicy { epoch: 0 }))
        } else {
            Err("not admitted")
        }
    }

    async fn signer(&self, issuer: &OidcIssuer) -> Result<Arc<IssuerSigner>, &'static str> {
        self.issuers.signer(issuer).await.map_err(|_| "no signer")
    }

    async fn end_compromised_session(
        &self,
        session: SessionId,
        action: &'static str,
    ) -> Result<(), &'static str> {
        self.ended.lock().unwrap().push((session, action));
        Ok(())
    }
}

/// The host's stable subject for `account`: an opaque identifier that is
/// not the account's own.
fn subject_of(account: &Account) -> uuid::Uuid {
    uuid::Uuid::from_u128(0x0192_b1e0_7c3a_7f4e_8a5d_0000_0000_0000 + u128::from(account.0))
}

fn code_grant(code: &str) -> CodeGrant<'_> {
    CodeGrant {
        code: Some(code),
        redirect_uri: Some(REDIRECT),
        code_verifier: Some(VERIFIER),
    }
}

fn refused<E: std::fmt::Debug>(failure: GrantFailure<E>) -> (TokenError, String) {
    match failure {
        GrantFailure::Refused(error, description) => (error, description.into_owned()),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The verified access-token claims of `response`.
async fn access_claims(host: &Host, response: &TokenResponse) -> crate::jwt::AccessTokenClaims {
    host.issuers
        .verifier(&host.issuer)
        .await
        .unwrap()
        .validate_access_token_for(&response.access_token, ORDERS)
        .unwrap()
}

// One user's two sign-ins are two sessions with their own identifiers, each
// associated with the same user; the tokens carry the host's stable subject
// for that user and no `pid`, each session records the issuer and subject
// its tokens carried, and a renewal keeps both the session and the user.
// Bug prevented: the session kept no record of the subject it was issued, so
// its logout was addressed by whatever the registration said later.
#[tokio::test]
async fn test_user_association_is_stable_across_sessions_and_renewal() {
    let host = Host::new().await;
    let first_code = host.authorize(Account(7));
    let second_code = host.authorize(Account(7));

    let first = redeem_code(&host, code_grant(&first_code)).await.unwrap();
    let second = redeem_code(&host, code_grant(&second_code)).await.unwrap();

    assert!(first.id_token.is_none());
    for response in [&first, &second] {
        let claims = access_claims(&host, response).await;
        assert_eq!(claims.sub, subject_of(&Account(7)).to_string());
        assert!(claims.pid.is_none());
    }
    let issued = sid_core::models::IssuedSubject {
        issuer_id: host.issuer.id,
        sub: subject_of(&Account(7)),
    };
    let (first_session, second_session) = host.grants.with(|g| {
        assert_eq!(g.sessions.len(), 2);
        assert_ne!(g.sessions[0].id, g.sessions[1].id);
        for session in &g.sessions {
            assert_eq!(session.profile_id, Account(7));
            assert_eq!(session.client_id.as_deref(), Some("cabinet"));
            assert_eq!(session.issued, Some(issued));
        }
        assert!(g.refresh.iter().all(|t| t.profile_id == Account(7)));
        assert!(g.codes.iter().all(|c| c.used));
        (g.sessions[0].id, g.sessions[1].id)
    });

    let renewed = refresh(&host, first.refresh_token.as_deref())
        .await
        .unwrap();
    assert_eq!(
        access_claims(&host, &renewed).await.sub,
        subject_of(&Account(7)).to_string()
    );
    host.grants.with(|g| {
        let rotated = g
            .refresh
            .iter()
            .find(|t| {
                t.token_hash == OAuth2Server::hash_token(renewed.refresh_token.as_deref().unwrap())
            })
            .unwrap();
        assert_eq!(rotated.session_id, first_session);
        assert_ne!(rotated.session_id, second_session);
        assert_eq!(rotated.profile_id, Account(7));
    });
}

// A code used a second time is refused and the session of its first use
// ends (RFC 6749 §4.1.2).
#[tokio::test]
async fn test_reused_code_ends_its_first_session() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    redeem_code(&host, code_grant(&code)).await.unwrap();
    let first = host.grants.with(|g| g.sessions[0].id);

    let (error, _) = refused(redeem_code(&host, code_grant(&code)).await.unwrap_err());

    assert_eq!(error, TokenError::InvalidGrant);
    assert_eq!(host.ended(), vec![(first, "auth_code.reuse")]);
}

// A used code ends its first session only for a request that could have
// redeemed it: the code's client, with its redirect URI and PKCE verifier,
// under the client's DPoP policy. A request failing any of these is refused
// and the session stays; the genuine repeat still ends it, once.
// Bug prevented: anyone who learned a used code's value ended the session
// it was redeemed into, without the client's credentials or verifier.
#[tokio::test]
async fn test_a_used_code_ends_nothing_for_a_request_that_could_not_redeem_it() {
    let mut host = Host::new().await;
    let code = host.authorize(Account(7));
    redeem_code(&host, code_grant(&code)).await.unwrap();
    let first = host.grants.with(|g| g.sessions[0].id);

    for (case, request) in [
        (
            "another verifier",
            CodeGrant {
                code: Some(&code),
                redirect_uri: Some(REDIRECT),
                code_verifier: Some("another-verifier-another-verifier-another-ve"),
            },
        ),
        (
            "no verifier",
            CodeGrant {
                code: Some(&code),
                redirect_uri: Some(REDIRECT),
                code_verifier: None,
            },
        ),
        (
            "another redirect URI",
            CodeGrant {
                code: Some(&code),
                redirect_uri: Some("https://other.sid.example.com/callback"),
                code_verifier: Some(VERIFIER),
            },
        ),
    ] {
        let (error, _) = refused(redeem_code(&host, request).await.unwrap_err());
        assert_eq!(error, TokenError::InvalidGrant, "{case}");
        assert!(host.ended().is_empty(), "{case} ended the session");
    }

    // Another client presenting the code.
    let own = host.client.client_id.clone();
    host.client.client_id = "another-client".into();
    let (error, _) = refused(redeem_code(&host, code_grant(&code)).await.unwrap_err());
    assert_eq!(error, TokenError::InvalidGrant);
    assert!(host.ended().is_empty(), "another client ended the session");
    host.client.client_id = own;

    // The client's DPoP policy refuses the request as sent.
    host.client.dpop.mode = sid_core::models::DpopMode::Required;
    let failure = redeem_code(&host, code_grant(&code)).await.unwrap_err();
    assert!(matches!(failure, GrantFailure::Host(_)), "{failure:?}");
    assert!(
        host.ended().is_empty(),
        "a request the DPoP policy refuses ended the session"
    );
    host.client.dpop.mode = sid_core::models::DpopMode::Accepted;

    // The genuine repeat: the session of the first use ends.
    let (error, _) = refused(redeem_code(&host, code_grant(&code)).await.unwrap_err());
    assert_eq!(error, TokenError::InvalidGrant);
    assert_eq!(host.ended(), vec![(first, "auth_code.reuse")]);
}

// A used code presented again after its lifetime ended, while its record is
// still kept, is the same repeated exchange: the session of this grant ends
// for the request that could have redeemed it and for no other. A code that
// expired unused gives no tokens.
// Bug prevented: an expiry check ahead of the reuse branch would let a
// replay made after the code's lifetime leave the session it produced alive.
#[tokio::test]
async fn test_a_used_code_repeated_after_its_expiry_still_ends_its_session() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    redeem_code(&host, code_grant(&code)).await.unwrap();
    let first = host.grants.with(|g| g.sessions[0].id);
    let unused = host.authorize(Account(7));
    let past = Timestamp::now() - SignedDuration::from_secs(1);
    host.grants.with(|g| {
        for stored in &mut g.codes {
            stored.expires_at = past;
        }
    });

    let stranger = CodeGrant {
        code: Some(&code),
        redirect_uri: Some(REDIRECT),
        code_verifier: Some("another-verifier-another-verifier-another-ve"),
    };
    let (error, _) = refused(redeem_code(&host, stranger).await.unwrap_err());
    assert_eq!(error, TokenError::InvalidGrant);
    assert!(host.ended().is_empty(), "a stranger ended the session");

    let (error, _) = refused(redeem_code(&host, code_grant(&unused)).await.unwrap_err());
    assert_eq!(error, TokenError::InvalidGrant);
    assert!(host.ended().is_empty(), "an unused code ended a session");
    assert_eq!(host.grants.with(|g| g.sessions.len()), 1);

    let (error, _) = refused(redeem_code(&host, code_grant(&code)).await.unwrap_err());
    assert_eq!(error, TokenError::InvalidGrant);
    assert_eq!(host.ended(), vec![(first, "auth_code.reuse")]);
}

// A code without its parameters is an `invalid_request` naming the missing
// one, before the client is even looked at.
#[tokio::test]
async fn test_code_grant_names_the_missing_parameter() {
    let host = Host::new().await;
    let failure = redeem_code(
        &host,
        CodeGrant {
            code: Some("x"),
            redirect_uri: Some(""),
            code_verifier: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        failure,
        GrantFailure::MissingParameter("redirect_uri")
    ));
}

// The tokens are refused, and nothing is stored, when the code's account no
// longer exists.
#[tokio::test]
async fn test_code_of_a_gone_account_is_refused() {
    let mut host = Host::new().await;
    host.gone.push(Account(7));
    let code = host.authorize(Account(7));

    let (error, _) = refused(redeem_code(&host, code_grant(&code)).await.unwrap_err());

    assert_eq!(error, TokenError::InvalidGrant);
    host.grants.with(|g| {
        assert!(g.sessions.is_empty());
        assert!(!g.codes[0].used);
    });
}

// A refresh rotates the token within its family: the new one is the
// account's and continues the family, the presented one is replaced.
#[tokio::test]
async fn test_a_grant_the_requirements_no_longer_admit_issues_nothing() {
    use std::sync::atomic::Ordering;
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    let presented = first.refresh_token.unwrap();

    // The account's protection grew past the grant's authentication.
    host.admitted.store(false, Ordering::SeqCst);
    assert!(matches!(
        refresh(&host, Some(&presented)).await,
        Err(GrantFailure::Host("not admitted"))
    ));
    host.grants.with(|g| {
        assert!(
            g.refresh.iter().all(|t| t.replaced_by.is_none()),
            "a refused refresh rotates nothing"
        );
    });
    let unredeemed = host.authorize(Account(7));
    assert!(matches!(
        redeem_code(&host, code_grant(&unredeemed)).await,
        Err(GrantFailure::Host("not admitted"))
    ));

    host.admitted.store(true, Ordering::SeqCst);
    refresh(&host, Some(&presented)).await.unwrap();
}

// A grant admitted under a login policy commits under that policy's fence:
// a policy written between the admission and the commit refuses both the
// code redemption and the refresh, and nothing is stored.
#[tokio::test]
async fn test_a_policy_changed_after_admission_commits_no_grant() {
    use std::sync::atomic::Ordering;
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    let presented = first.refresh_token.unwrap();
    let unredeemed = host.authorize(Account(7));

    host.grants.1.store(1, Ordering::SeqCst);
    assert!(matches!(
        refresh(&host, Some(&presented)).await,
        Err(GrantFailure::Storage(sid_core::Error::Fenced(_)))
    ));
    assert!(matches!(
        redeem_code(&host, code_grant(&unredeemed)).await,
        Err(GrantFailure::Storage(sid_core::Error::Fenced(_)))
    ));
    host.grants.with(|g| {
        assert!(g.refresh.iter().all(|t| t.replaced_by.is_none()));
        assert_eq!(
            g.sessions.len(),
            1,
            "the fenced redemption stored no session"
        );
    });
}

// A refresh issues the same kind of credential for the same scopes as the
// grant it continues (RFC 6749 §6): its kind follows the grant's target, never
// the request, and it takes no requested scope at all, so it cannot widen.
// Shown for both user grant kinds a resource token carries.
#[tokio::test]
async fn test_refresh_keeps_the_grants_kind_and_scopes() {
    use crate::jwt::{IssuedCredential, UserGrant};
    for (grant, kind) in [
        (UserGrant::Delegated, IssuedCredential::Delegated),
        (UserGrant::AccountApi, IssuedCredential::AccountApi),
    ] {
        let mut host = Host::new().await;
        host.target = target_with(&host.client, grant);
        let code = host.authorize(Account(7));
        let first = redeem_code(&host, code_grant(&code)).await.unwrap();
        let issued = access_claims(&host, &first).await;

        let renewed = refresh(&host, first.refresh_token.as_deref())
            .await
            .unwrap();
        let refreshed = access_claims(&host, &renewed).await;

        assert_eq!(issued.credential_kind, Some(kind), "{kind:?}");
        assert_eq!(refreshed.credential_kind, Some(kind), "{kind:?}");
        assert_eq!(refreshed.scope, issued.scope, "{kind:?}");
        assert_eq!(refreshed.scope, "account", "{kind:?}");
    }
}

// A refresh names the user exactly as the session's tokens did: the same
// issuer, subject and session. When the host's mapping gives the account
// another subject since (a changed registration, a removed binding), the old
// grant gets no token for that other subject and the host allocates nothing
// for it; the presented token is not rotated, so the grant resumes if the
// mapping stands again.
// Bug prevented: refresh resolved the subject anew, so one session could
// carry two subjects and a removed binding was allocated again by an old
// grant.
#[tokio::test]
async fn test_refresh_keeps_the_subject_the_session_was_issued() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    let issued = access_claims(&host, &first).await;
    assert_eq!(issued.sub, subject_of(&Account(7)).to_string());

    // The mapping moved: refusal, nothing allocated, nothing rotated.
    host.remapped.store(1, std::sync::atomic::Ordering::SeqCst);
    let allocated_before = host.allocated.lock().unwrap().len();
    let failure = refresh(&host, first.refresh_token.as_deref())
        .await
        .unwrap_err();
    assert!(
        matches!(
            failure,
            GrantFailure::Host("the session's subject no longer stands")
        ),
        "{failure:?}"
    );
    assert_eq!(
        host.allocated.lock().unwrap().len(),
        allocated_before,
        "an old grant made the host allocate a subject"
    );
    assert!(host.ended().is_empty());

    // The mapping stands again: the same token continues, same subject.
    host.remapped.store(0, std::sync::atomic::Ordering::SeqCst);
    let renewed = refresh(&host, first.refresh_token.as_deref())
        .await
        .unwrap();
    let refreshed = access_claims(&host, &renewed).await;
    assert_eq!(refreshed.sub, issued.sub);
    assert_eq!(refreshed.iss, issued.iss);
    assert_eq!(refreshed.sid, issued.sid);
}

// A session that records no issued subject, or one issued by another
// issuer, renews nothing: its tokens cannot be continued here.
#[tokio::test]
async fn test_refresh_needs_the_sessions_own_issued_subject() {
    for case in ["none", "another issuer"] {
        let host = Host::new().await;
        let code = host.authorize(Account(7));
        let first = redeem_code(&host, code_grant(&code)).await.unwrap();
        host.grants.with(|g| {
            g.sessions[0].issued = match case {
                "none" => None,
                _ => Some(sid_core::models::IssuedSubject {
                    issuer_id: IssuerId::generate(),
                    sub: subject_of(&Account(7)),
                }),
            };
        });

        let (error, _) = refused(
            refresh(&host, first.refresh_token.as_deref())
                .await
                .unwrap_err(),
        );
        assert_eq!(error, TokenError::InvalidGrant, "{case}");
    }
}

#[tokio::test]
async fn test_refresh_rotates_within_the_family() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    let presented = first.refresh_token.unwrap();

    let second = refresh(&host, Some(&presented)).await.unwrap();

    let new = second.refresh_token.unwrap();
    host.grants.with(|g| {
        let old = g
            .refresh
            .iter()
            .find(|t| t.token_hash == OAuth2Server::hash_token(&presented))
            .unwrap();
        let rotated = g
            .refresh
            .iter()
            .find(|t| t.token_hash == OAuth2Server::hash_token(&new))
            .unwrap();
        assert!(old.revoked);
        assert_eq!(old.replaced_by, Some(rotated.id));
        assert_eq!(rotated.family_id, old.family_id);
        assert_eq!(rotated.profile_id, Account(7));
        assert_eq!(rotated.session_id, old.session_id);
    });
}

// A client its registration allows the code grant only redeems its code, the
// tokens carrying no refresh token it may not use, and a client allowed
// neither redeems nothing: `unauthorized_client` (RFC 6749 §5.2), the code
// left unused. Bug prevented: an issuer serving both grants issued them to
// a client registered for one, the host alone deciding whether to check.
#[tokio::test]
async fn test_a_grant_is_issued_only_as_the_client_is_allowed() {
    let host = Host::new().await;
    host.allowing(&["refresh_token"]);
    let code = host.authorize(Account(7));
    let (error, _) = refused(redeem_code(&host, code_grant(&code)).await.unwrap_err());
    assert_eq!(error, TokenError::UnauthorizedClient);
    host.grants
        .with(|g| assert!(!g.codes[0].used, "the code stays unused"));

    host.allowing(&["authorization_code"]);
    let issued = redeem_code(&host, code_grant(&code)).await.unwrap();
    assert!(issued.refresh_token.is_none(), "no refresh token to use");
    let stored = host.grants.with(|g| g.refresh.len());
    host.allowing(&["authorization_code"]);
    let (error, _) = refused(refresh(&host, Some("any")).await.unwrap_err());
    assert_eq!(error, TokenError::UnauthorizedClient);
    host.grants.with(|g| assert_eq!(g.refresh.len(), stored));
}

// Refresh permission withdrawn from the client's registration before a
// renewal refuses that renewal as `unauthorized_client` and leaves the
// family as it was: no rotation and no revocation. Allowed again, the same
// token renews. Bug prevented: a refusal for a withdrawn permission that
// rotated or revoked the family the client still holds.
#[tokio::test]
async fn test_a_withdrawn_refresh_permission_keeps_the_family() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    let presented = first.refresh_token.unwrap();

    host.allowing(&["authorization_code"]);
    let (error, _) = refused(refresh(&host, Some(&presented)).await.unwrap_err());
    assert_eq!(error, TokenError::UnauthorizedClient);
    host.grants.with(|g| {
        assert_eq!(g.refresh.len(), 1, "nothing rotated");
        assert!(!g.refresh[0].revoked, "the family stands");
    });
    assert!(host.ended().is_empty());

    host.allowing(&["authorization_code", "refresh_token"]);
    refresh(&host, Some(&presented))
        .await
        .expect("the same token renews once allowed again");
}

// A rotated token presented after its grace window revokes its whole family
// and ends its session.
#[tokio::test]
async fn test_reused_refresh_token_ends_family_and_session() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    let presented = first.refresh_token.unwrap();
    let second = refresh(&host, Some(&presented)).await.unwrap();
    host.grants.with(|g| {
        for token in &mut g.refresh {
            if token.replaced_by.is_some() {
                token.grace_expires_at = Some(Timestamp::now() - SignedDuration::from_secs(1));
            }
        }
    });

    let (error, _) = refused(refresh(&host, Some(&presented)).await.unwrap_err());

    assert_eq!(error, TokenError::InvalidGrant);
    let session = host.grants.with(|g| g.sessions[0].id);
    assert_eq!(host.ended(), vec![(session, "token.reuse")]);
    let (error, _) = refused(
        refresh(&host, second.refresh_token.as_deref())
            .await
            .unwrap_err(),
    );
    assert_eq!(error, TokenError::InvalidGrant, "the family is revoked");
}

// A copied key-bound refresh token presented without proof of its key is
// refused before anything else: it cannot rotate, and a retired one cannot
// end its family and session, so token-only theft is no sign-out primitive.
#[tokio::test]
async fn test_a_bound_token_without_its_key_ends_nothing() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    host.proving(Some("key-1"));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    // Bound as a public native client's token is (the fixture client is
    // confidential, whose tokens issuance leaves unbound).
    let bind = |host: &Host| {
        host.grants.with(|g| {
            for token in &mut g.refresh {
                token.dpop_jkt = Some("key-1".into());
            }
        })
    };
    bind(&host);
    let presented = first.refresh_token.unwrap();
    let second = refresh(&host, Some(&presented)).await.unwrap();
    bind(&host);
    host.grants.with(|g| {
        for token in &mut g.refresh {
            if token.replaced_by.is_some() {
                token.grace_expires_at = Some(Timestamp::now() - SignedDuration::from_secs(1));
            }
        }
    });

    for key in [None, Some("key-2")] {
        host.proving(key);
        let failure = refresh(&host, Some(&presented)).await.unwrap_err();
        assert!(
            matches!(failure, GrantFailure::ProofMismatch),
            "{failure:?}"
        );
    }
    assert!(host.ended().is_empty(), "a session ended without the key");
    host.proving(Some("key-1"));
    assert!(
        refresh(&host, second.refresh_token.as_deref())
            .await
            .is_ok(),
        "the family was revoked without the key"
    );
}

// A refresh whose session has ended is refused.
#[tokio::test]
async fn test_refresh_after_session_end_is_refused() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    host.grants.with(|g| g.sessions.clear());

    let (error, description) = refused(
        refresh(&host, first.refresh_token.as_deref())
            .await
            .unwrap_err(),
    );

    assert_eq!(error, TokenError::InvalidGrant);
    assert_eq!(description, "session ended");
}

// A session past its absolute end whose row is still stored (cleanup has not
// run yet) ends refresh like a removed one: its refresh token is still valid,
// but no token is issued and nothing is rotated. Issuing would hand out an
// access token whose `exp` is the session's past end and keep the refresh
// family alive past the session.
#[tokio::test]
async fn test_refresh_of_an_expired_session_is_refused() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    let presented = first.refresh_token.unwrap();
    host.grants
        .with(|g| g.sessions[0].expires_at = Timestamp::now() - SignedDuration::from_secs(1));

    let (error, description) = refused(refresh(&host, Some(&presented)).await.unwrap_err());

    assert_eq!(error, TokenError::InvalidGrant);
    assert_eq!(description, "session ended");
    host.grants.with(|g| {
        assert_eq!(g.refresh.len(), 1, "no token was rotated in");
        assert!(
            !g.refresh[0].revoked,
            "the presented token was not replaced"
        );
    });
}

// A session whose end is exactly now has ended: a token is valid only before
// its `exp` (RFC 7519 §4.1.4), so one issued now would already be expired.
#[tokio::test]
async fn test_refresh_at_the_session_end_is_refused() {
    let host = Host::new().await;
    let code = host.authorize(Account(7));
    let first = redeem_code(&host, code_grant(&code)).await.unwrap();
    host.grants
        .with(|g| g.sessions[0].expires_at = Timestamp::now());

    let (error, description) = refused(
        refresh(&host, first.refresh_token.as_deref())
            .await
            .unwrap_err(),
    );

    assert_eq!(error, TokenError::InvalidGrant);
    assert_eq!(description, "session ended");
}
