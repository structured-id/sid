// SPDX-License-Identifier: AGPL-3.0-only
//! The authorization code and refresh token grants of a token endpoint
//! (RFC 6749 §4.1.3, §6) for any authenticated account type. The host resolves
//! the client, the target, the proof of possession and the account; this
//! module keeps the grant checks and the atomic transitions of the code and
//! the refresh token family.

use std::borrow::Cow;
use std::fmt::Display;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::{SignedDuration, Timestamp};
use sid_core::models::dpop::DPopBinding;
use sid_core::models::{
    ActorFence, AuditEntry, AuthCodeRedemption, DpopMode, DpopPolicy, IssuedSubject,
    MutationContext, OAuth2Client, OidcIssuer, ResourceId, Session, SessionId,
};
use sid_plugin::GrantStore;
use tracing::warn;

use crate::issuer::IssuerSigner;
use crate::oauth2::{IdTokenSource, OAuth2Server, RefreshRefusal, TokenError, TokenResponse};
use crate::target::Target;

pub mod report;
pub mod revoke;

/// How long the session a redeemed code starts lasts.
const GRANT_SESSION_TTL_HOURS: i64 = 24;

/// Why a grant gave no tokens.
#[derive(Debug)]
pub enum GrantFailure<E> {
    /// A required request parameter is missing (RFC 6749 §5.2
    /// `invalid_request`).
    MissingParameter(&'static str),
    /// The request does not authenticate its client.
    Client(crate::client_auth::ClientRefusal),
    /// The grant is refused with an RFC 6749 §5.2 error.
    Refused(TokenError, Cow<'static, str>),
    /// The refresh token is bound to another DPoP key (RFC 9449 §5).
    ProofMismatch,
    /// Grant state could not be read or written.
    Storage(sid_core::Error),
    /// The tokens could not be built.
    Issuance(sid_core::Error),
    /// The host refused the request or failed to resolve part of it.
    Host(E),
}

impl<E> GrantFailure<E> {
    /// The same failure with the host's own refusal or failure in another
    /// vocabulary.
    pub fn map_host<F>(self, host: impl FnOnce(E) -> F) -> GrantFailure<F> {
        match self {
            Self::MissingParameter(field) => GrantFailure::MissingParameter(field),
            Self::Client(refusal) => GrantFailure::Client(refusal),
            Self::Refused(error, description) => GrantFailure::Refused(error, description),
            Self::ProofMismatch => GrantFailure::ProofMismatch,
            Self::Storage(e) => GrantFailure::Storage(e),
            Self::Issuance(e) => GrantFailure::Issuance(e),
            Self::Host(e) => GrantFailure::Host(host(e)),
        }
    }

    fn invalid_grant(description: impl Into<Cow<'static, str>>) -> Self {
        Self::Refused(TokenError::InvalidGrant, description.into())
    }
}

/// What an ID token carries beyond the authentication and the subject,
/// owned by the grant that issues it.
#[derive(Debug, Clone)]
pub struct IdTokenAccount {
    /// The Binding presentation of the sign-in the host's request redeems,
    /// when the client is a SID installation's federation client and the
    /// holder's executor made one for it; carried in the ID token only.
    pub presentation: Option<serde_json::Value>,
    /// The enrollment of the installation that issued that presentation's
    /// passport, received with it.
    pub issuer_site: Option<sid_core::models::SiteEnrollment>,
    /// The confirmation of the invitation the client's request named, made
    /// for the same sign-in.
    pub invitation_confirmation: Option<serde_json::Value>,
}

impl IdTokenAccount {
    fn source(&self) -> IdTokenSource<'_> {
        IdTokenSource {
            presentation: self.presentation.as_ref(),
            issuer_site: self.issuer_site.as_ref(),
            invitation_confirmation: self.invitation_confirmation.as_ref(),
        }
    }
}

/// The claims a grant's tokens carry for its account, as the host resolves
/// them for one client and scope set.
#[derive(Debug, Clone)]
pub struct AccountClaims {
    /// The `sub` the token issuer gives this client for the account.
    pub sub: String,
    pub roles: Vec<String>,
    /// Present when the account can be described in an ID token.
    pub id_token: Option<IdTokenAccount>,
    pub custom_claims: Option<crate::claim_mapping::AddedClaims>,
}

/// What a token endpoint host supplies to a grant. One value serves one
/// request: it knows the request's client credentials, resource values and
/// proof.
#[async_trait]
pub trait GrantHost: Send + Sync {
    /// The authenticated account sessions, codes and refresh tokens belong to.
    type Owner: Clone + Display + Send + Sync + 'static;
    /// The account the host resolves an owner to.
    type Account: Send + Sync;
    /// A refusal or failure of the host, returned as is.
    type Error: Send;

    fn store(&self) -> &dyn GrantStore<Owner = Self::Owner>;
    fn oauth2(&self) -> &OAuth2Server;

    /// The client the request authenticates as and the issuer serving it.
    async fn client(&self) -> Result<(OAuth2Client, OidcIssuer), Self::Error>;

    /// The resource a grant bound to `bound` is redeemed for, if the request
    /// may have it (RFC 8707 §2.2).
    async fn resume_target(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        bound: ResourceId,
    ) -> Result<Target, Self::Error>;

    /// The request's DPoP proof, validated under `policy`, the DPoP policy
    /// that applies to this request
    /// ([`crate::dpop::DPopValidator::validate_for_client`]); `None` for a
    /// request without one that the policy admits.
    async fn proof(&self, policy: &DpopPolicy) -> Result<Option<DPopBinding>, Self::Error>;

    /// The account `owner` names; `None` when it no longer exists.
    async fn account(&self, owner: &Self::Owner) -> Result<Option<Self::Account>, Self::Error>;

    /// The claims the tokens issued to `client` by `issuer` for `target`
    /// carry for `account` under `session`. `scopes` are those the access
    /// token carries for its resource, the ones its conditional attributes
    /// go by; whether an ID Token is issued is the grant's own decision, not
    /// read from them.
    ///
    /// While `session` records no issued subject this is a first issuance:
    /// the host resolves the subject, allocating what the hop needs.
    /// Otherwise the tokens continue a session that was issued that subject:
    /// the host answers with exactly that subject while it still stands for
    /// the account at this client, and refuses otherwise. It allocates
    /// nothing then: an old grant never acquires a new subject.
    async fn claims(
        &self,
        account: &Self::Account,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        target: &Target,
        scopes: &[String],
        session: &Session<Self::Owner>,
    ) -> Result<AccountClaims, Self::Error>;

    /// Refuse unless the login requirements in force for `client`, with the
    /// protection the credential owner's account has now, still admit the
    /// authentication `session` reports: a grant continues only while they
    /// do, so a second factor enabled after a password-only authentication
    /// ends that grant's issuance. A session authorized as the
    /// organization's own use of its application (`session.own_use`) also
    /// needs `issuer`'s organization to operate `client` and `target` still,
    /// or a decision of the holder covering the same grant. Returns the
    /// requirements' fence, which the grant's commit holds to.
    async fn admit(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        target: &Target,
        session: &Session<Self::Owner>,
    ) -> Result<Option<ActorFence>, Self::Error>;

    /// The signer of `issuer`.
    async fn signer(&self, issuer: &OidcIssuer) -> Result<Arc<IssuerSigner>, Self::Error>;

    /// End session `session` and what depends on it: one of its credentials
    /// was replayed, as `action` names.
    async fn end_compromised_session(
        &self,
        session: SessionId,
        action: &'static str,
    ) -> Result<(), Self::Error>;
}

/// The grants every issuer serving user sign-in serves at its token endpoint
/// (RFC 6749 §4.1.3, §6). A composition may serve more; a grant it serves
/// neither here nor itself is `unsupported_grant_type`, decided before the
/// client is authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantType {
    AuthorizationCode,
    RefreshToken,
}

impl GrantType {
    /// The common grant `grant_type` names, if it names one.
    pub fn of(grant_type: &str) -> Option<Self> {
        match grant_type {
            "authorization_code" => Some(Self::AuthorizationCode),
            "refresh_token" => Some(Self::RefreshToken),
            _ => None,
        }
    }

    /// The `grant_type` value, as a client's registration lists it.
    pub fn name(self) -> &'static str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::RefreshToken => "refresh_token",
        }
    }
}

/// The grant a token request names, as every issuer selects it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenGrant<X> {
    /// A grant every issuer serving user sign-in serves.
    Common(GrantType),
    /// A grant the composition serves itself.
    Served(X),
}

/// The grant `grant_type` names, in the order every issuer selects it: a
/// common grant first, then one `served` by the composition, otherwise
/// `unsupported_grant_type` (RFC 6749 §5.2), decided before the client is
/// authenticated. Whether the client may use the grant is the grant's own
/// check after authentication.
pub fn select_grant<X>(
    grant_type: &str,
    served: impl FnOnce(&str) -> Option<X>,
) -> Result<TokenGrant<X>, TokenError> {
    if let Some(grant) = GrantType::of(grant_type) {
        return Ok(TokenGrant::Common(grant));
    }
    served(grant_type)
        .map(TokenGrant::Served)
        .ok_or(TokenError::UnsupportedGrantType)
}

/// A token request (RFC 6749 §3.2) in the order every issuer decides it:
/// the grant `grant_type` names is selected first, a common one or one the
/// composition `served`, else `unsupported_grant_type`, whatever the client
/// presented; then the client authentication the request presents, read by
/// `credentials`; then `grant` issues the selected grant for that client.
/// Whether the client may use it is the grant's own check after
/// authentication. A composition supplies its own grants, proof and subject
/// through `served` and `grant`; it cannot reorder these decisions.
pub async fn token<X, T, E, F>(
    grant_type: &str,
    served: impl FnOnce(&str) -> Option<X>,
    credentials: impl FnOnce() -> Result<
        crate::client_auth::ClientAuthentication,
        crate::client_auth::ClientRefusal,
    >,
    grant: impl FnOnce(TokenGrant<X>, crate::client_auth::ClientAuthentication) -> F,
) -> Result<T, GrantFailure<E>>
where
    F: std::future::Future<Output = Result<T, GrantFailure<E>>>,
{
    let selected = select_grant(grant_type, served)
        .map_err(|error| GrantFailure::Refused(error, "unsupported grant_type".into()))?;
    let auth = credentials().map_err(GrantFailure::Client)?;
    grant(selected, auth).await
}

/// A common grant's request parameters, as the token request carries them.
#[derive(Clone, Copy, Default)]
pub struct GrantRequest<'a> {
    pub code: Option<&'a str>,
    pub redirect_uri: Option<&'a str>,
    pub code_verifier: Option<&'a str>,
    pub refresh_token: Option<&'a str>,
}

/// Tokens for the common `grant` of `request`, through the grant's own
/// operation: every host issuing it runs the same checks in the same order.
pub async fn issue<H: GrantHost>(
    host: &H,
    grant: GrantType,
    request: GrantRequest<'_>,
) -> Result<TokenResponse, GrantFailure<H::Error>> {
    match grant {
        GrantType::AuthorizationCode => {
            redeem_code(
                host,
                CodeGrant {
                    code: request.code,
                    redirect_uri: request.redirect_uri,
                    code_verifier: request.code_verifier,
                },
            )
            .await
        }
        GrantType::RefreshToken => refresh(host, request.refresh_token).await,
    }
}

/// The parameters of an authorization code grant request.
#[derive(Clone, Copy)]
pub struct CodeGrant<'a> {
    pub code: Option<&'a str>,
    pub redirect_uri: Option<&'a str>,
    pub code_verifier: Option<&'a str>,
}

fn required<'a, E>(
    value: Option<&'a str>,
    field: &'static str,
) -> Result<&'a str, GrantFailure<E>> {
    value
        .filter(|v| !v.is_empty())
        .ok_or(GrantFailure::MissingParameter(field))
}

/// The context of a grant's commit, held to the admission's `fence`: a step
/// of the token endpoint's sign-in, which goes on under maintenance.
fn fenced(audit: AuditEntry, fence: Option<ActorFence>) -> MutationContext {
    let ctx = MutationContext::from(audit).for_purpose(sid_core::models::MutationPurpose::SignIn);
    match fence {
        Some(fence) => ctx.fenced_by(fence),
        None => ctx,
    }
}

/// The client and issuer the host resolves, refused as `unauthorized_client`
/// unless the client's current registration allows `grant` (RFC 6749 §5.2).
/// The issuer serving a grant does not give it to a client registered
/// without it; a host may restrict further, never allow more.
async fn client_allowed<H: GrantHost>(
    host: &H,
    grant: GrantType,
) -> Result<(OAuth2Client, OidcIssuer), GrantFailure<H::Error>> {
    let (client, issuer) = host.client().await.map_err(GrantFailure::Host)?;
    if !client.is_grant_type_allowed(grant.name()) {
        return Err(GrantFailure::Refused(
            TokenError::UnauthorizedClient,
            "the client may not use this grant".into(),
        ));
    }
    Ok((client, issuer))
}

async fn end_compromised<H: GrantHost>(
    host: &H,
    session: Option<SessionId>,
    action: &'static str,
) -> Result<(), GrantFailure<H::Error>> {
    let Some(session) = session else {
        return Ok(());
    };
    warn!(%session, action, "credential replayed; revoking its session");
    host.end_compromised_session(session, action)
        .await
        .map_err(GrantFailure::Host)
}

/// The issuer and `sub` an application session's tokens carry, as the session
/// records them. A subject is the local ProfileId or a BindingId, both
/// UUIDs: anything else is a host defect, and no tokens are issued for it.
pub fn issued_subject<E>(issuer: &OidcIssuer, sub: &str) -> Result<IssuedSubject, GrantFailure<E>> {
    let sub = uuid::Uuid::parse_str(sub).map_err(|e| {
        GrantFailure::Issuance(sid_core::Error::Internal(format!(
            "the subject is not an opaque identifier: {e}"
        )))
    })?;
    Ok(IssuedSubject {
        issuer_id: issuer.id,
        sub,
    })
}

/// Redeem an authorization code (RFC 6749 §4.1.3) for tokens of a new
/// session. A code used before is refused and the session of its first use
/// ends (RFC 6749 §4.1.2); of concurrent redemptions exactly one gets tokens.
pub async fn redeem_code<H: GrantHost>(
    host: &H,
    request: CodeGrant<'_>,
) -> Result<TokenResponse, GrantFailure<H::Error>> {
    let raw_code = required(request.code, "code")?;
    let redirect_uri = required(request.redirect_uri, "redirect_uri")?;
    let (client, issuer) = client_allowed(host, GrantType::AuthorizationCode).await?;

    let code_hash = OAuth2Server::hash_token(raw_code);
    let auth_code = host
        .store()
        .get_auth_code_by_hash(&code_hash)
        .await
        .map_err(GrantFailure::Storage)?
        .ok_or_else(|| GrantFailure::invalid_grant("authorization code not found"))?;
    if auth_code.used {
        // A used code ends the session of its first use only for a request
        // that could have redeemed it: the code's client with its redirect
        // URI and PKCE verifier, under the client's DPoP policy (the proof
        // is admitted here, once). Anyone else merely knows the code's
        // value, and ending a session is not theirs to cause.
        host.oauth2()
            .check_repeated_exchange(&client, &auth_code, request.code_verifier, redirect_uri)
            .map_err(|e| GrantFailure::invalid_grant(e.to_string()))?;
        host.proof(&client.dpop).await.map_err(GrantFailure::Host)?;
        end_compromised(host, auth_code.session_id, "auth_code.reuse").await?;
        return Err(GrantFailure::invalid_grant(
            "authorization code already used",
        ));
    }

    // Every refusal here (expired, other client or redirect URI, PKCE) is
    // `invalid_grant` (RFC 6749 §5.2, RFC 7636 §4.6).
    let exchanged = host
        .oauth2()
        .validate_code_exchange(&client, auth_code, request.code_verifier, redirect_uri)
        .map_err(|e| GrantFailure::invalid_grant(e.to_string()))?;
    // The tokens are for the resource the code was issued for, and only
    // while the client still has access to it.
    let target = host
        .resume_target(&issuer, &client, exchanged.resource())
        .await
        .map_err(GrantFailure::Host)?;

    let owner = exchanged.profile_id();
    let account = host
        .account(owner)
        .await
        .map_err(GrantFailure::Host)?
        .ok_or_else(|| GrantFailure::invalid_grant("the code's account no longer exists"))?;

    // The application's session reports the authentication of the session
    // that authorized the code (`auth_time`, `amr`, `acr`) and ends with it.
    // It records no address: the request comes from the application's server.
    let mut session = Session::new(
        owner.clone(),
        None,
        Timestamp::now() + SignedDuration::from_hours(GRANT_SESSION_TTL_HOURS),
    )
    .with_grant_authentication(exchanged.authentication());
    session.client_id = Some(client.client_id.clone());
    session.scopes = exchanged.scopes().to_vec();
    session.own_use = exchanged.own_use();
    session.invitation = exchanged.invitation();
    let fence = host
        .admit(&issuer, &client, &target, &session)
        .await
        .map_err(GrantFailure::Host)?;

    let proof = host.proof(&client.dpop).await.map_err(GrantFailure::Host)?;
    // The scopes the access token carries, computed once: its `scope` and
    // the attributes conditional on a scope go by the same set.
    let token_scopes = target.granted_scopes(exchanged.scopes());
    let mut claims = host
        .claims(&account, &issuer, &client, &target, &token_scopes, &session)
        .await
        .map_err(GrantFailure::Host)?;
    // The proof made when the code was authorized goes into the ID Token of
    // this redemption and nowhere else: a refresh carries none.
    if let (Some(made), Some(id_token)) = (exchanged.presentation(), claims.id_token.as_mut()) {
        id_token.presentation = Some(serde_json::from_slice(made).map_err(|e| {
            GrantFailure::Issuance(sid_core::Error::Internal(format!(
                "the code's presentation is not JSON: {e}"
            )))
        })?);
        id_token.issuer_site = exchanged.issuer_site().cloned();
        id_token.invitation_confirmation = exchanged
            .invitation_confirmation()
            .and_then(sid_core::models::InvitationConfirmation::claim);
    }
    // The session keeps who its tokens name the user as, for the logout it
    // owes this client when it ends.
    session.issued = Some(issued_subject(&issuer, &claims.sub)?);
    let signer = host.signer(&issuer).await.map_err(GrantFailure::Host)?;
    let (mut response, refresh) = host
        .oauth2()
        .issue_tokens_for(
            &signer,
            &claims.sub,
            &claims.roles,
            &session,
            &client,
            &target,
            exchanged.scopes(),
            &token_scopes,
            exchanged.nonce(),
            proof.as_ref(),
            claims.custom_claims.as_ref(),
            claims.id_token.as_ref().map(IdTokenAccount::source),
        )
        .map_err(GrantFailure::Issuance)?;
    // A client not allowed to refresh gets no refresh token: the family's
    // record still commits with the session, unusable without its value.
    if !client.is_grant_type_allowed(GrantType::RefreshToken.name()) {
        response.refresh_token = None;
    }

    // The code, the session and the refresh token commit together, while
    // the requirements that admitted them hold.
    let redemption = host
        .store()
        .redeem_auth_code(
            &code_hash,
            &session,
            &refresh,
            fenced(
                AuditEntry::user(
                    owner.to_string(),
                    "auth_code.exchange",
                    session.id.to_string(),
                ),
                fence,
            ),
        )
        .await
        .map_err(GrantFailure::Storage)?;
    if let AuthCodeRedemption::AlreadyRedeemed { session_id } = redemption {
        end_compromised(host, session_id, "auth_code.reuse").await?;
        return Err(GrantFailure::invalid_grant(
            "authorization code already used",
        ));
    }
    tracing::info!(%owner, "issued tokens via authorization_code");
    Ok(response)
}

/// Rotate a refresh token (RFC 6749 §6): new tokens for the same session,
/// resource and scopes, the presented token replaced in one write. A rotated
/// token presented after its grace window ends its family and session.
pub async fn refresh<H: GrantHost>(
    host: &H,
    refresh_token: Option<&str>,
) -> Result<TokenResponse, GrantFailure<H::Error>> {
    let raw_token = required(refresh_token, "refresh_token")?;
    // Checked before the token is read: a refusal for permission withdrawn
    // since neither rotates nor revokes the family.
    let (client, issuer) = client_allowed(host, GrantType::RefreshToken).await?;

    let token_hash = OAuth2Server::hash_token(raw_token);
    let presented = host
        .store()
        .get_refresh_token_by_hash(&token_hash)
        .await
        .map_err(GrantFailure::Storage)?
        .ok_or_else(|| GrantFailure::invalid_grant("refresh token not found"))?;

    // A key-bound refresh token is used only with a proof for its key
    // (RFC 9449 §5), checked before its rotation state: without the key a
    // copied token neither rotates nor, when retired, ends its family and
    // session, so token-only theft is no sign-out primitive. The binding
    // outlives the client's settings: a token already bound takes the proof
    // for its key whatever the client's mode is now, DPoP turned off
    // included, and the key check below refuses a request without one; only
    // a token never bound follows the mode.
    let policy = if presented.dpop_jkt.is_some() {
        DpopPolicy {
            mode: DpopMode::Accepted,
            client_bound: false,
            ..client.dpop
        }
    } else {
        client.dpop
    };
    let proof = host.proof(&policy).await.map_err(GrantFailure::Host)?;
    if let Some(bound) = presented.dpop_jkt.as_deref()
        && proof.as_ref().map(|b| b.jkt.as_str()) != Some(bound)
    {
        return Err(GrantFailure::ProofMismatch);
    }

    let validated = match host.oauth2().validate_refresh(presented, &client) {
        Ok(validated) => validated,
        Err(RefreshRefusal::Reused {
            session_id,
            family_id,
        }) => {
            // Whoever holds the family is not the client alone: the family and
            // its session end; a failure to revoke fails the request.
            warn!(%family_id, "refresh token reused; revoking family and session");
            host.store()
                .revoke_refresh_tokens_by_family(
                    family_id,
                    fenced(
                        AuditEntry::system("token.reuse", family_id.to_string()),
                        None,
                    ),
                )
                .await
                .map_err(GrantFailure::Storage)?;
            end_compromised(host, Some(session_id), "token.reuse").await?;
            return Err(GrantFailure::invalid_grant(
                "refresh token reused, all tokens revoked",
            ));
        }
        // Every refresh refusal is `invalid_grant` (RFC 6749 §5.2).
        Err(refusal) => return Err(GrantFailure::invalid_grant(refusal.to_string())),
    };
    // Refresh keeps the resource of its grant and never acquires another;
    // access revoked since ends further issuance.
    let target = host
        .resume_target(&issuer, &client, validated.resource())
        .await
        .map_err(GrantFailure::Host)?;

    let owner = validated.profile_id();
    let account = host
        .account(owner)
        .await
        .map_err(GrantFailure::Host)?
        .ok_or_else(|| GrantFailure::invalid_grant("the token's account no longer exists"))?;
    // A session past its absolute end has ended even while its row awaits
    // cleanup: tokens it bounds would be issued already expired, and a
    // refresh never extends the session's end.
    let session = host
        .store()
        .get_session(validated.session_id())
        .await
        .map_err(GrantFailure::Storage)?
        .filter(|session| !session.is_expired())
        .ok_or_else(|| GrantFailure::invalid_grant("session ended"))?;
    let fence = host
        .admit(&issuer, &client, &target, &session)
        .await
        .map_err(GrantFailure::Host)?;

    // The renewed tokens name the user as the session's tokens did: same
    // issuer, same subject, same session. A session issued by another issuer,
    // or recording no subject, has nothing to continue here.
    let issued = session
        .issued
        .filter(|issued| issued.issuer_id == issuer.id)
        .ok_or_else(|| {
            GrantFailure::invalid_grant("the session's tokens were not issued by this issuer")
        })?;
    // The scopes the access token carries now, computed once: a scope the
    // resource no longer grants takes its conditional attributes with it.
    let token_scopes = target.granted_scopes(validated.scopes());
    let claims = host
        .claims(&account, &issuer, &client, &target, &token_scopes, &session)
        .await
        .map_err(GrantFailure::Host)?;
    // Whatever the host answered, one session carries one subject.
    if claims.sub != issued.sub.to_string() {
        return Err(GrantFailure::Issuance(sid_core::Error::Internal(
            "the host answered a continued session with another subject".into(),
        )));
    }
    let signer = host.signer(&issuer).await.map_err(GrantFailure::Host)?;
    let (response, mut rotated_to) = host
        .oauth2()
        .issue_tokens_for(
            &signer,
            &claims.sub,
            &claims.roles,
            &session,
            &client,
            &target,
            validated.scopes(),
            &token_scopes,
            None,
            proof.as_ref(),
            claims.custom_claims.as_ref(),
            claims.id_token.as_ref().map(IdTokenAccount::source),
        )
        .map_err(GrantFailure::Issuance)?;
    // The new token continues the presented token's family.
    rotated_to.family_id = validated.family_id();

    // The presented token was revoked meanwhile (sign-out, reuse): nothing is
    // issued.
    let rotated = host
        .store()
        .rotate_refresh_token(
            validated.id(),
            &rotated_to,
            Timestamp::now()
                + SignedDuration::from_secs(
                    sid_core::models::refresh_token::DEFAULT_GRACE_WINDOW_SECS,
                ),
            fenced(
                AuditEntry::user(owner.to_string(), "token.rotate", rotated_to.id.to_string()),
                fence,
            ),
        )
        .await
        .map_err(GrantFailure::Storage)?;
    if !rotated {
        return Err(GrantFailure::invalid_grant("refresh token revoked"));
    }
    tracing::info!(%owner, "rotated refresh token");
    Ok(response)
}

#[cfg(test)]
mod tests;
