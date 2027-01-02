// SPDX-License-Identifier: AGPL-3.0-only
//! The authorization endpoint's core (RFC 6749 §4.1, OpenID Connect Core
//! §3.1.2), shared by the typed RPC, where a bearer token names the session,
//! and the browser endpoint, where the IdP session cookie does. A browser
//! request the user must first sign in for is kept server-side and
//! continued by an opaque reference, never rebuilt from the URL the sign-in
//! page returns to.

use std::sync::Arc;

use base64::Engine;
use jiff::Timestamp;
use sid_authn::caller::{CallerError, Verified};
use sid_authn::challenge_store::{ChallengeStore, ChallengeStoreError};
use sid_authn::issuer::AddressedIssuer;
use sid_authn::login_policy::{LoginDecision, Unmet};
use sid_authn::oauth2::AuthorizeError;
use sid_authn::oauth2::prompt::Prompt;
use sid_authn::target::Target;
use sid_core::Error as SidError;
use sid_core::models::own_use::{OwnUse, RequiredClaimMissing};
use sid_core::models::session::AuthLevel;
use sid_core::models::{
    AuditEntry, AuthorizationOperation, AuthorizationOperationId, AuthorizationStatus, ClaimLevel,
    ClaimRequest, CompletionOutcome, InviteId, MutationContext, OAuth2Client, OidcIssuer, OrgId,
    ProfileId, RequestedInvitation, Session, SessionId, SiteId,
};
use sid_proto::sid::v1::{
    OAuth2AuthorizeRequest, OAuth2AuthorizeResponse, SignInContext, SignInEntry,
    o_auth2_authorize_response,
};
use tracing::info;

use super::accepted_invitation::{InviteForSession, NamedInvite};
use super::invitation_link::InvitationLink;
use super::{OAuth, OAuthError};
use crate::sign_in::SignIn;

/// Why an authorization request is refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum AuthorizationError {
    /// The request names no active client of the issuer whose endpoint it
    /// reached; RFC 6749 §4.1.2.1 forbids redirecting this one.
    #[error("unknown client")]
    UnknownClient,
    /// The request itself is refused, with its RFC 6749 §4.1.2.1 error (an
    /// unregistered redirect URI is never redirected to).
    #[error(transparent)]
    Request(#[from] AuthorizeError),
    /// The application's login requirements ask for more first.
    #[error("a step-up is required")]
    StepUp(Unmet),
    /// No current consent covers the request and this entry point cannot
    /// hold the user's decision; a caller saying it showed a screen is not
    /// consent (authz/consent-flow.md, return the protocol outcome).
    #[error("the user's consent is required")]
    ConsentRequired,
    /// The login policy changed while the code was committed; the
    /// authorization is asked again.
    #[error("the login policy changed")]
    PolicyChanged,
    /// The authorizing session ended, may not authorize, or was
    /// authenticated too long ago for the request: sign in again.
    #[error("the session has ended")]
    SessionEnded,
    /// The organization's own application requires a claim this outside
    /// identity's entry did not bring for it: a fresh entry can.
    #[error(transparent)]
    EntryLacksClaim(RequiredClaimMissing),
    /// The continued request is not one this issuer is waiting to complete,
    /// the same for every cause.
    #[error("not an authorization request this issuer is waiting to complete")]
    NotWaiting,
    /// The caller's token may not authorize (an application's).
    #[error(transparent)]
    Caller(#[from] CallerError),
    /// The requirements, issuer or target could not be decided.
    #[error(transparent)]
    OAuth(#[from] OAuthError),
    /// The kept request could not be read or written.
    #[error(transparent)]
    Ceremony(#[from] ChallengeStoreError),
    /// No random reference could be drawn for a kept request.
    #[error("operating system random source unavailable")]
    RandomUnavailable,
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// A failure of this installation; its cause is in the log.
    #[error("internal error")]
    Internal,
}

/// Prefix of the `request_uri` that continues a kept request, the form of
/// RFC 9126 §2.2.
pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// Prefix of the `request_uri` that continues a decided authorization
/// operation at its issuer.
pub const OPERATION_URI_PREFIX: &str = "urn:sid:authorization-operation:";

/// The GET of the authorization endpoint at `issuer_url` that continues
/// operation `id` of `client_id`: the only continuation a consent decision
/// returns (authz/consent-flow.md, resume at the issuer). It carries no code,
/// token or destination; the issuer completes only for the session that
/// reviewed the operation.
pub fn operation_continuation(
    issuer_url: &str,
    client_id: &str,
    id: AuthorizationOperationId,
) -> Option<url::Url> {
    let mut url = url::Url::parse(&format!("{issuer_url}/oauth2/authorize")).ok()?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &format!("{OPERATION_URI_PREFIX}{id}"));
    Some(url)
}

/// The authorization request `operation` holds, at the issuer whose handle
/// is `handle`, for `resource`: what its client and redirect URI are judged
/// by again wherever the operation is read or continued.
fn operation_request(
    operation: &AuthorizationOperation,
    handle: &str,
    resource: &sid_core::models::ProtectedResource,
) -> OAuth2AuthorizeRequest {
    OAuth2AuthorizeRequest {
        client_id: operation.client_id.clone(),
        redirect_uri: operation.redirect_uri.clone(),
        response_type: operation.response_type.clone(),
        scope: Some(operation.scopes.join(" ")),
        state: operation.state.clone(),
        code_challenge: operation.code_challenge.clone(),
        code_challenge_method: operation.code_challenge_method.clone(),
        nonce: operation.nonce.clone(),
        // The level the relying party asked for is judged again: an
        // elevation that lapsed during the review issues no code.
        acr_values: operation.acr_values.clone(),
        issuer_handle: handle.to_owned(),
        resource: vec![resource.indicator.to_string()],
        prompt: None,
        max_age: None,
        request_uri: None,
        // The operation is past its sign-in.
        sign_in: None,
        // A site's signed request was verified when the operation began; its
        // continuation decides on the operation's kept claim requests.
        claims: None,
        // So was the invite it names, which the operation keeps.
        invite: None,
        invitation: None,
    }
}

pub use sid_authn::relying_party::SignInChoice;

/// The choice a request's `sign_in` states; a value this issuer does not
/// know states none.
pub fn requested_sign_in(sign_in: Option<i32>) -> SignInChoice {
    match sign_in.map(SignInEntry::try_from) {
        Some(Ok(SignInEntry::Authority)) => SignInChoice::Authority,
        _ => SignInChoice::Ordinary,
    }
}

/// `choice` as a request's `sign_in` carries it.
fn wire_sign_in(choice: SignInChoice) -> Option<i32> {
    match choice {
        SignInChoice::Ordinary => None,
        SignInChoice::Authority => Some(SignInEntry::Authority as i32),
    }
}

/// How long a kept authorization request waits for the user to sign in.
const CONTINUATION_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// Parse space-separated `acr_values` into the highest level asked for
/// (OpenID Connect Core 1.0 §3.1.2.1), canonical URNs or plain names; `None`
/// when none is recognized.
pub fn requested_acr(acr_values: &str) -> Option<AuthLevel> {
    acr_values
        .split_whitespace()
        .filter_map(AuthLevel::from_acr_value)
        .max()
}

/// An authorization request the browser endpoint keeps while the user signs
/// in, or while a cross-site POST continues on the issuer host.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingAuthorization {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
    acr_values: Option<String>,
    issuer_handle: String,
    resource: Vec<String>,
    prompt: Option<String>,
    max_age: Option<u32>,
    /// When the request arrived: `prompt=login` and `max_age` count from it.
    arrived_at: Timestamp,
    /// The account selection `prompt=select_account` asked for has been
    /// offered on the sign-in page.
    account_offered: bool,
    /// The sign-in the user chose when the request arrived: what its
    /// continuation carries does not replace it. Required, like every other
    /// field: a kept request that does not state it was not written by this
    /// build, is not read as one, and its sign-in starts again within the
    /// minutes such a request lives.
    sign_in: SignInChoice,
    /// The `claims` request parameter as sent (OpenID Connect Core 1.0
    /// §5.5): its continuation carries exactly this one.
    claims: Option<String>,
    /// The invite named by its code or by its notice's reference, as sent.
    invite: Option<String>,
    invitation: Option<String>,
    /// The user was sent to sign in for that invite: the sign-in goes on
    /// without it when their authority did not confirm it.
    invite_entered: bool,
}

impl PendingAuthorization {
    /// `request` as it arrives now.
    pub fn arrived(request: OAuth2AuthorizeRequest) -> Self {
        Self {
            client_id: request.client_id,
            redirect_uri: request.redirect_uri,
            response_type: request.response_type,
            scope: request.scope,
            state: request.state,
            code_challenge: request.code_challenge,
            code_challenge_method: request.code_challenge_method,
            nonce: request.nonce,
            acr_values: request.acr_values,
            issuer_handle: request.issuer_handle,
            resource: request.resource,
            prompt: request.prompt,
            max_age: request.max_age,
            arrived_at: Timestamp::now(),
            account_offered: false,
            sign_in: requested_sign_in(request.sign_in),
            claims: request.claims,
            invite: request.invite,
            invitation: request.invitation,
            invite_entered: false,
        }
    }

    /// The invite this request names.
    pub(super) fn named_invite(&self) -> Option<NamedInvite> {
        NamedInvite::from_parameters(self.invite.as_deref(), self.invitation.as_deref())
    }

    /// The resources this request names, as sent.
    pub(super) fn resources(&self) -> &[String] {
        &self.resource
    }

    /// Whether this request of `client`, for `target` at `issuer`, reads an
    /// accepted invite: the scopes its validation will grant name that read.
    pub(super) fn reads_acceptance(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        target: &Target,
    ) -> bool {
        let requested: Vec<String> = self
            .scope
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        OAuth::reads_acceptance(issuer, target, &client.filter_scopes(&requested))
    }

    /// The sign-in the user chose for this request.
    pub fn sign_in(&self) -> SignInChoice {
        self.sign_in
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn issuer_handle(&self) -> &str {
        &self.issuer_handle
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }

    /// What this request asks of the sign-in at `now` (OpenID Connect Core
    /// 1.0 §3.1.2.1): the highest level `acr_values` names, and how recent
    /// an authentication must be. `prompt=login` asks for one after the
    /// request arrived and `max_age` for one within its seconds, both
    /// counted from arrival as the authorization counts them.
    pub fn sign_in_requirements(&self, now: Timestamp) -> SignInRequirements {
        let elapsed =
            std::time::Duration::try_from(now.duration_since(self.arrived_at)).unwrap_or_default();
        let login = self
            .prompt
            .as_deref()
            .is_some_and(|p| p.split_whitespace().any(|v| v == "login"))
            .then_some(elapsed);
        let max_age = self.max_age.map(|seconds| {
            std::time::Duration::from_secs(u64::from(seconds)).saturating_sub(elapsed)
        });
        SignInRequirements {
            acr: self.acr_values.as_deref().and_then(requested_acr),
            max_age: match (login, max_age) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
            claims: Vec::new(),
            use_scope: None,
            invitation: None,
        }
    }

    /// The request as the typed RPC carries it.
    pub fn request(&self) -> OAuth2AuthorizeRequest {
        OAuth2AuthorizeRequest {
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            response_type: self.response_type.clone(),
            scope: self.scope.clone(),
            state: self.state.clone(),
            code_challenge: self.code_challenge.clone(),
            code_challenge_method: self.code_challenge_method.clone(),
            nonce: self.nonce.clone(),
            acr_values: self.acr_values.clone(),
            issuer_handle: self.issuer_handle.clone(),
            resource: self.resource.clone(),
            prompt: self.prompt.clone(),
            max_age: self.max_age,
            request_uri: None,
            sign_in: wire_sign_in(self.sign_in),
            claims: self.claims.clone(),
            invite: self.invite.clone(),
            invitation: self.invitation.clone(),
        }
    }
}

/// The claim requests `client`'s federation site signed for exactly
/// `request` at `issuer`, when the client was registered from a site's
/// admission: its statement in the presentation claim's request of the
/// `claims` parameter, verified against the participant certificate of the
/// admission the client was registered on (which the caller checked still
/// stands), for exactly this issuer, client, redirect URI, nonce, state and
/// PKCE challenge, within the entry's time. None for any other client, which
/// may not send one. A site's request without one is refused: dropping it
/// never turns a requirement into identity alone. The verified request
/// carries the condition the site offers for the answer it holds.
pub fn site_disclosure_request(
    issuer: &OidcIssuer,
    client: &OAuth2Client,
    request: &sid_authn::oauth2::ValidatedAuthorizeRequest,
    claims: Option<&str>,
) -> Result<Option<sid_fed::disclosure_request::DisclosureRequest>, AuthorizeError> {
    use sid_fed::disclosure_request as signed;
    let refused = |why: &dyn std::fmt::Display| {
        info!(client = %client.client_id, reason = %why, "a disclosure request is refused");
        AuthorizeError::DisclosureRequest
    };
    let statement = claims
        .map(|claims| signed::carried(claims, sid_core::models::claim_mapping::PRESENTATION_CLAIM))
        .transpose()
        .map_err(|e| refused(&e))?
        .flatten();
    if client.participant_admission.is_none() {
        return match statement {
            Some(_) => Err(refused(&"the client is no registered site")),
            None => Ok(None),
        };
    }
    let statement = statement.ok_or_else(|| refused(&"the site's entry carries none"))?;
    let admission = site_admission(client)
        .ok_or_else(|| refused(&"the client's site admission is unreadable"))?;
    let participant = sid_fed::participant::Participant {
        organization: OrgId::from_uuid(admission.recipient_org).map_err(|e| refused(&e))?,
        site: SiteId::from_uuid(admission.site).map_err(|e| refused(&e))?,
        mounts: vec![admission.mount.clone()],
    };
    let verified = signed::verify_disclosure_request(
        &statement,
        &admission.certificate,
        &participant,
        &signed::EntryContext {
            issuer: &issuer.canonical_url,
            client_id: &request.client_id,
            redirect_uri: &request.redirect_uri,
            nonce: request.nonce.as_deref().unwrap_or_default(),
            state: request.state.as_deref().unwrap_or_default(),
            code_challenge: request.code_challenge.as_deref().unwrap_or_default(),
        },
        std::time::SystemTime::now(),
    )
    .map_err(|e| refused(&e))?;
    Ok(Some(verified))
}

/// The admission `client` was registered on as a federation site; none for
/// any other client or one whose admission cannot be read.
pub(super) fn site_admission(client: &OAuth2Client) -> Option<sid_fed::admission::Admission> {
    sid_fed::admission::Admission::registered(client.participant_admission.as_deref()?)
}

/// The answer the site names as held, with where its verified request
/// derives the condition: the organization and site of the admission its
/// client was registered on, this entry's parameters and the claims it
/// signed, each checked when the request was verified. None when it names
/// none.
fn offered_request(
    issuer: &OidcIssuer,
    client: &OAuth2Client,
    admitted: &Admitted,
) -> Option<sid_fed::held_disclosure::HeldOffer> {
    let condition = admitted.held_disclosure?;
    let claims = admitted.site_request.as_deref()?;
    let admission = site_admission(client)?;
    let validated = &admitted.validated;
    Some(sid_fed::held_disclosure::HeldOffer {
        request: sid_fed::held_disclosure::ConditionRequest {
            organization: admission.recipient_org,
            site: admission.site,
            issuer: issuer.canonical_url.clone(),
            client_id: validated.client_id.clone(),
            redirect_uri: validated.redirect_uri.clone(),
            nonce: validated.nonce.clone().unwrap_or_default(),
            claims: claims
                .iter()
                .map(sid_fed::disclosure_request::RequestedClaim::from)
                .collect(),
        },
        condition,
    })
}

/// What a kept authorization request asks of the sign-in it waits for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignInRequirements {
    /// The level asked for, if any the installation knows.
    pub acr: Option<AuthLevel>,
    /// How recent the authentication must be now, if a limit is asked.
    pub max_age: Option<std::time::Duration>,
    /// The claims the request's client registered, exactly: a federated
    /// entry's site signs them for its issuer and admits nobody without the
    /// required ones.
    pub claims: Vec<ClaimRequest>,
    /// The use this request is for: its client and the resource its
    /// tokens will be for, as a digest kept at this installation only. A
    /// holder's decisions are kept for this use alone.
    pub use_scope: Option<[u8; 32]>,
    /// The invite of this installation the request names, where the user's
    /// own authority answers whether it is theirs.
    pub invitation: Option<InviteId>,
}

/// What an operation keeps of the site's request it verified.
struct KeptSiteRequest<'a> {
    claims: &'a [ClaimRequest],
    held_disclosure: Option<[u8; 32]>,
    invitation: Option<RequestedInvitation>,
}

/// A request admitted for a session: the policy fence its code commits
/// under, the validated request and its target.
struct Admitted {
    fence: Option<sid_core::models::ActorFence>,
    validated: sid_authn::oauth2::ValidatedAuthorizeRequest,
    target: Target,
    /// What the client's federation site signed for exactly this request,
    /// verified; none for any other client. It, not the client's
    /// registration or the request's scopes, is what the site asks of the
    /// holder: reviewed, required and presented.
    site_request: Option<Vec<ClaimRequest>>,
    /// The condition naming the answer the site already holds, as that
    /// signed request offered it; none when it offered none.
    held_disclosure: Option<[u8; 32]>,
    /// The invitation that signed request named, to be confirmed to the site
    /// unless the holder declines it; none when it named none, or none
    /// delivered to this account.
    requested_invitation: Option<RequestedInvitation>,
    /// The invite of this installation the user accepts for the client's
    /// application, unless they decline it; none when the request named
    /// none, or none of theirs.
    accepts: Option<InviteId>,
    /// The last second that signed request speaks for, as the site signed
    /// it; none for any other client and for a continued operation, whose
    /// expiry already ends with it.
    site_not_after: Option<i64>,
    /// Whether the issuer's own Profiles' evidence owner presents
    /// verifications to this recipient: see [`provable`].
    verifiable: bool,
}

impl Admitted {
    /// Whether the granted token reads an accepted invite at `issuer`.
    fn reads_acceptance(&self, issuer: &OidcIssuer) -> bool {
        OAuth::reads_acceptance(issuer, &self.target, &self.validated.scopes)
    }

    /// The claims this request asks of the holder: the site's signed request
    /// for a federation site's client, else the client's registered ones.
    fn requested<'a>(&'a self, client: &'a OAuth2Client) -> &'a [ClaimRequest] {
        self.site_request
            .as_deref()
            .unwrap_or(&client.claim_requests)
    }

    /// The claims a review of this request covers, with `held` the grants
    /// the holder's consent holds now: the whole disclosure an approval
    /// replaces. For a site, its signed request and every claim disclosed to
    /// it before, with its value now, so a changed value or a withdrawn one
    /// is confirmed as part of the replacement; a scope adds nothing. What
    /// is presented stays the signed request alone.
    fn review_requests(
        &self,
        client: &OAuth2Client,
        held: &[sid_core::models::ClaimGrant],
    ) -> Vec<ClaimRequest> {
        match &self.site_request {
            // An entry by identity alone reviews no claim, even asked to
            // consent again: it replaces nothing the recipient holds.
            Some(signed) if signed.is_empty() => Vec::new(),
            Some(signed) => {
                // Only what this source can present is offered. A claim
                // disclosed before keeps its conditions in the review of the
                // whole replacement: a subscribed one may stay subscribed.
                let mut requests: Vec<ClaimRequest> = signed
                    .iter()
                    .filter(|r| provable(r, self.verifiable))
                    .cloned()
                    .collect();
                for grant in held.iter().filter(|g| g.is_active()) {
                    if requests.iter().any(|r| r.claim_name == grant.claim_name) {
                        continue;
                    }
                    // The form the holder decided stays the form reviewed.
                    requests.push(grant.kept_request());
                }
                requests
            }
            None => sid_core::models::consent::review_requests(
                &client.claim_requests,
                &self.validated.scopes,
                held,
            ),
        }
    }
}

/// Whether this source can present `request`: a value from the approved
/// snapshot always; a verification, or a value asked with its verification,
/// only where `verifiable`, the issuer's own Profiles' evidence owner, signs
/// the source's statement of the confirmation. That owner refuses the approval
/// or the presentation when it holds no such confirmation; nothing here claims
/// one.
pub(super) fn provable(request: &ClaimRequest, verifiable: bool) -> bool {
    verifiable
        || (request.claim_type == sid_core::models::consent::ClaimType::Data
            && !request.requires_verification)
}

/// Whether `request` is answered with the source's statement of its
/// confirmation: a confirmation without the value, or a value asked with
/// its verification.
pub(super) fn verifies(request: &ClaimRequest) -> bool {
    request.claim_type == sid_core::models::consent::ClaimType::Attestation
        || request.requires_verification
}

/// What the holder's decisions leave open of an admitted request.
struct StandingDecisions {
    /// How the site's signed request is answered; none for an entry by
    /// identity alone and for any other client.
    disclosure: Option<super::SiteDisclosure>,
    /// The claims asked for need the holder's review.
    claims_owed: bool,
    /// The client itself is not admitted to its resource and scopes, asked
    /// apart from the claims an approved disclosure answers.
    client_owed: bool,
    /// What the code covers as the organization's own use of its
    /// application; none where the holder's decisions cover the request.
    own_use: Option<OwnUse>,
}

/// How the holder's consent stands on one claim request.
#[derive(Debug, PartialEq, Eq)]
enum GrantStanding {
    /// Shared with the value the holder approved, of exactly the request's
    /// type and in a sharing mode the request admits.
    Approved,
    /// Explicitly refused by the holder.
    Refused,
    /// Never decided, or decided for another type or a mode the request
    /// does not admit: it needs the holder's decision.
    Undecided,
}

/// Where `held`, the holder's active consent to a client, stands on
/// `request`. A verification it requires travels as the value's flag, so a
/// verified value approved bare answers it; the source's signed evidence of
/// one is approved in the recipient's disclosure, never here.
fn standing(
    held: Option<&sid_core::models::ConsentRecord>,
    request: &ClaimRequest,
) -> GrantStanding {
    let Some(grant) = held
        .filter(|c| c.status.is_active())
        .and_then(|c| c.grants.iter().find(|g| g.claim_name == request.claim_name))
    else {
        return GrantStanding::Undecided;
    };
    if grant.claim_type != request.claim_type {
        return GrantStanding::Undecided;
    }
    // A refusal stands only for the form it refused: the bare value and the
    // value with its verification are different requests.
    if !grant.is_active() {
        return if grant.decides_form_of(request) {
            GrantStanding::Refused
        } else {
            GrantStanding::Undecided
        };
    }
    // A value approved unverified does not stand for a request that requires
    // its verification: the holder decides again, over a verified value when
    // one is held now. What the client already received is not withdrawn: it
    // carries its verification flag for the client's own policy.
    let satisfies = |d: &sid_core::models::DisclosedValue| {
        !request.requires_verification || d.verified == Some(true)
    };
    if grant.disclosed.as_ref().is_some_and(satisfies) && request.admits(grant.mode.sharing()) {
        GrantStanding::Approved
    } else {
        GrantStanding::Undecided
    }
}

/// A continued operation's outcome, with where its client is answered.
pub struct Continuation {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub outcome: BrowserAuthorization,
}

/// What an admitted authorization request leads to.
pub enum Authorized {
    /// Current consent covers it: the authorization response.
    Code(OAuth2AuthorizeResponse),
    /// The user decides first: the operation to hold that decision, not yet
    /// stored.
    ConsentOwed(Box<AuthorizationOperation>),
    /// The holder's consent covers it, and it presents values of the
    /// recipient's approved disclosure: the holder's client opens and checks
    /// them first. The operation awaiting that presentation, not yet stored;
    /// nothing is decided on it.
    PresentationOwed(Box<AuthorizationOperation>),
}

/// What the browser endpoint answers an authorization request with.
pub enum BrowserAuthorization {
    /// The authorization response for the client.
    Answer(OAuth2AuthorizeResponse),
    /// The user reviews the request on the consent page; the stored
    /// operation holds it and the decision.
    Consent { operation: AuthorizationOperationId },
    /// The user declined the request on the consent page: `access_denied`
    /// for the client (RFC 6749 §4.1.2.1).
    Denied,
    /// The user signs in (or interacts) first; the request is kept under
    /// `reference` for the sign-in page to return to.
    SignIn { reference: String },
    /// `prompt=none` asked for no interaction and one is needed: the OIDC
    /// error for the client (OpenID Connect Core §3.1.2.6).
    NoInteraction(&'static str),
}

/// The authorization response telling a client the user declined to sign in
/// for its request: `access_denied` (RFC 6749 §4.1.2.1) at `redirect_uri`,
/// with the request's `state` and the issuer (RFC 9207 §2).
pub struct Declined {
    pub redirect_uri: String,
    pub issuer: String,
    pub state: Option<String>,
}

impl OAuth {
    /// The active client `request` names and the issuer serving it, with its
    /// exact redirect URI registered. Established before anything else, the
    /// caller included: every later error is reported by redirecting there,
    /// which RFC 6749 §4.1.2.1 forbids for an unknown client or an
    /// unregistered URI. A client of another issuer than the one whose
    /// endpoint this is counts as unknown, as does a request naming another
    /// issuer than the one a call `addressed` by its path.
    pub async fn authorize_client(
        &self,
        request: &OAuth2AuthorizeRequest,
        addressed: Option<&AddressedIssuer>,
    ) -> Result<(OAuth2Client, OidcIssuer), AuthorizationError> {
        if addressed
            .is_some_and(|addressed| addressed.0.handle.to_string() != request.issuer_handle)
        {
            return Err(AuthorizationError::UnknownClient);
        }
        let client = self
            .storage
            .get_oauth2_client(&request.client_id)
            .await?
            .ok_or(AuthorizationError::UnknownClient)?;
        // The same check as at the token endpoint: an inactive client, one of
        // another issuer, or a federation site whose admission no longer
        // stands starts no interaction and is redirected nowhere.
        let issuer = self
            .client_issuer(&request.issuer_handle, &client)
            .await
            .map_err(|e| match e {
                OAuthError::ClientRefused => AuthorizationError::UnknownClient,
                other => other.into(),
            })?;
        if !client.is_redirect_uri_allowed(&request.redirect_uri) {
            return Err(AuthorizeError::UnregisteredRedirectUri.into());
        }
        Ok((client, issuer))
    }

    /// What `session` may do with `request` to `client` at `issuer`: the
    /// request admitted (assurance, validation, target), then the code when
    /// current consent covers it, else the operation the user's decision is
    /// recorded on (authz/consent-flow.md, browser consent transaction).
    /// `consent_asked` is `prompt=consent`: it needs an actual decision for
    /// this request whatever consent is held.
    pub async fn authorize_with(
        &self,
        client: &OAuth2Client,
        issuer: &OidcIssuer,
        session: &Session,
        request: OAuth2AuthorizeRequest,
        consent_asked: bool,
    ) -> Result<Authorized, AuthorizationError> {
        let acr_values = request.acr_values.clone();
        let no_page = Prompt::parse(request.prompt.as_deref())?.none();
        let named = NamedInvite::of(&request);
        let mut admitted = self.admit(client, issuer, session, request, None).await?;
        let mut link_owed = false;
        if let Some(named) = named
            && admitted.reads_acceptance(issuer)
        {
            let found = self
                .named_invite(
                    (client, issuer),
                    session,
                    admitted.target.resource_id(),
                    named,
                )
                .await?;
            if let InviteForSession::Theirs { id, link } = found {
                let owed = matches!(link, InvitationLink::Owed(_));
                // Not asked where no page may be shown: an error there would
                // tell the application of the question.
                if !(owed && no_page) {
                    admitted.accepts = Some(id);
                    link_owed = owed;
                }
            }
        }
        if let Some(requested) = admitted.requested_invitation {
            let link = self
                .invitation_link((client, issuer), session.profile_id, &requested)
                .await;
            link_owed = matches!(link, InvitationLink::Owed(_));
            // Not asked where no page may be shown: an error there would tell
            // the site of the question. The entry goes on as an ordinary one.
            if link == InvitationLink::NotDelivered || link_owed && no_page {
                admitted.requested_invitation = None;
                link_owed = false;
            }
        }
        // `prompt=consent` asks for the holder's decision, which the
        // organization's own use does not replace.
        let own = if consent_asked {
            None
        } else {
            self.own_use_decisions((client, issuer), session.profile_id, &admitted)
                .await?
        };
        let (held, standing) = match own {
            Some(standing) => (None, standing),
            None => {
                self.holder_decisions((client, issuer), session.profile_id, &admitted)
                    .await?
            }
        };
        if consent_asked || standing.claims_owed || standing.client_owed || link_owed {
            // Where the recipient's approved disclosure answers the request,
            // only the client's admission or the invitation is asked: no
            // claim is reviewed and that disclosure stays as it is.
            // `prompt=consent` asks for the whole decision again.
            let claim_requests = if consent_asked || standing.claims_owed {
                admitted.review_requests(client, super::consent::held_grants(held.as_ref()))
            } else {
                Vec::new()
            };
            return Ok(Authorized::ConsentOwed(Box::new(Self::held_operation(
                &admitted,
                (issuer, session, acr_values),
                claim_requests,
                AuthorizationStatus::AwaitingConsent,
            ))));
        }
        if self
            .presentation_owed(
                (client, issuer),
                session.profile_id,
                &admitted,
                standing.disclosure.as_ref(),
            )
            .await?
        {
            return Ok(Authorized::PresentationOwed(Box::new(
                Self::held_operation(
                    &admitted,
                    (issuer, session, acr_values),
                    Vec::new(),
                    AuthorizationStatus::AwaitingPresentation,
                ),
            )));
        }
        self.issue(
            (client, issuer),
            session,
            admitted,
            &standing,
            None,
            (&[], &[]),
        )
        .await
        .map(Authorized::Code)
    }

    /// Whether the holder's client presents values or confirmations of the
    /// recipient's approved `disclosure` for the `admitted` request: they
    /// come only from that client, which opens and checks each. An entry by
    /// identity alone, and any other client, present none. Where the site
    /// names the answer it already holds and the owner's approved answer is
    /// exactly that one, nothing is opened: the entry is presented by
    /// reference, decided before any field is prepared.
    async fn presentation_owed(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        admitted: &Admitted,
        disclosure: Option<&super::SiteDisclosure>,
    ) -> Result<bool, AuthorizationError> {
        let (Some(owner), Some(disclosure)) = (
            self.evidence_owner(issuer),
            disclosure.filter(|d| d.presents()),
        ) else {
            return Ok(false);
        };
        let Some(offer) = offered_request(issuer, client, admitted) else {
            return Ok(true);
        };
        owner
            .answers_held(super::HeldAnswerQuery {
                profile,
                recipient: issuer.recipient_org,
                disclosure,
                offer: &offer,
            })
            .await
            .map(|by_reference| !by_reference)
            .map_err(super::presentation_refused)
    }

    /// The operation that holds `admitted` for `session` at `issuer` while
    /// it awaits `status`: reviewing `claim_requests`, or a presentation.
    fn held_operation(
        admitted: &Admitted,
        (issuer, session, acr_values): (&OidcIssuer, &Session, Option<String>),
        claim_requests: Vec<ClaimRequest>,
        status: AuthorizationStatus,
    ) -> AuthorizationOperation {
        let now = Timestamp::now();
        AuthorizationOperation {
            id: AuthorizationOperationId::generate(),
            issuer_id: issuer.id,
            client_id: admitted.validated.client_id.clone(),
            redirect_uri: admitted.validated.redirect_uri.clone(),
            response_type: "code".into(),
            state: admitted.validated.state.clone(),
            code_challenge: admitted.validated.code_challenge.clone(),
            // Validation admits S256 only (RFC 7636 §4.2).
            code_challenge_method: Some("S256".into()),
            nonce: admitted.validated.nonce.clone(),
            resource_id: admitted.target.resource_id(),
            scopes: admitted.validated.scopes.clone(),
            acr_values,
            claim_requests,
            site_request: admitted.site_request.clone(),
            held_disclosure: admitted.held_disclosure,
            requested_invitation: admitted.requested_invitation,
            invitation: admitted.accepts,
            session_id: session.id,
            profile_id: session.profile_id,
            status,
            revision: 0,
            decision: None,
            created_at: now,
            // A review never outlives the site's request it decides: it ends
            // with the request's last second, inclusive, when that comes
            // before the local limit.
            expires_at: match admitted
                .site_not_after
                .and_then(|second| second.checked_add(1))
                .and_then(|end| Timestamp::from_second(end).ok())
            {
                Some(end) => end.min(AuthorizationOperation::expiry_from(now)),
                None => AuthorizationOperation::expiry_from(now),
            },
            decided_at: None,
        }
    }

    /// What the `admitted` request leaves open as the organization's own use
    /// of its application (authz/consent-flow.md, own application Profile
    /// use); none when it is not one, and the holder's decisions cover it.
    /// Sign-in and the profile fields asked for need no decision. A scope
    /// beyond them does, held as the holder's consent to that scope. A
    /// required claim without an answer ends the request: an outside
    /// identity can bring it with a fresh entry, a Profile kept here cannot.
    async fn own_use_decisions(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        admitted: &Admitted,
    ) -> Result<Option<StandingDecisions>, AuthorizationError> {
        if !self
            .organization_operates(issuer, client, &admitted.target)
            .await?
        {
            return Ok(None);
        }
        let resource = admitted.target.resource_id();
        let scopes = &admitted.validated.scopes;
        let values = self.current_values(profile).await?;
        let own_use = OwnUse::of(
            &client.claim_requests,
            scopes,
            &values,
            super::own_application::use_of(&client.client_id, resource),
        )
        .map_err(|missing| {
            info!(client = %client.client_id, reason = %missing, "a required claim is not available");
            if values.uses.is_some() {
                AuthorizationError::EntryLacksClaim(missing)
            } else {
                AuthorizeError::AccessDenied.into()
            }
        })?;
        let beyond = OwnUse::beyond(scopes);
        let client_owed = !beyond.is_empty()
            && !self
                .storage
                .get_consent_by_client(profile, &client.client_id)
                .await?
                .is_some_and(|consent| consent.covers(resource, &beyond, &[]));
        Ok(Some(StandingDecisions {
            disclosure: None,
            claims_owed: false,
            client_owed,
            own_use: Some(own_use),
        }))
    }

    /// The holder's consent to the client, read once, and what it leaves
    /// open of the `admitted` request: it decides both whether a review is
    /// owed and what the code is issued on. An outside identity's consent
    /// covers only what its kept snapshot still holds: a field a replacement
    /// removed owes a new review.
    async fn holder_decisions(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        admitted: &Admitted,
    ) -> Result<(Option<sid_core::models::ConsentRecord>, StandingDecisions), AuthorizationError>
    {
        let committed = self
            .storage
            .get_consent_by_client(profile, &client.client_id)
            .await?;
        let held = self.as_kept(profile, committed).await?;
        let standing = self
            .standing_decisions(held.as_ref(), (client, issuer), profile, admitted)
            .await?;
        Ok((held, standing))
    }

    /// What the holder's decisions leave open of the `admitted` request.
    ///
    /// At a foreign recipient's site whose claims are presented from an
    /// approved disclosure these are two decisions. The disclosure belongs to
    /// the Profile and the recipient: its approved revision answers the
    /// request, whichever client or route asked for it. The client's
    /// admission, for its resource and scopes, is `held`, the holder's
    /// consent to exactly this client, and no approval given to another
    /// client stands for it. Everywhere else `held` decides both.
    async fn standing_decisions(
        &self,
        held: Option<&sid_core::models::ConsentRecord>,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        admitted: &Admitted,
    ) -> Result<StandingDecisions, AuthorizationError> {
        let requested = admitted.site_request.as_deref().unwrap_or_default();
        if requested.is_empty() || self.evidence_owner(issuer).is_none() {
            let claims_owed = self.consent_owed(held, client, profile, admitted).await?;
            return Ok(StandingDecisions {
                disclosure: (!requested.is_empty()).then(|| Self::site_disclosure(held, requested)),
                claims_owed,
                client_owed: false,
                own_use: None,
            });
        }
        let client_owed = !held.is_some_and(|c| {
            c.covers(
                admitted.target.resource_id(),
                &admitted.validated.scopes,
                &[],
            )
        });
        let answer = self
            .approved_answer((client, issuer), profile, requested)
            .await
            .map_err(super::presentation_refused)?;
        // With no approval in force, whatever the first page is for, it
        // reviews the whole request: there is nothing to rest it on.
        let unapproved = answer.is_none();
        let disclosure = match answer {
            Some(answer) => answer.disclosure,
            None => super::SiteDisclosure {
                requested: requested.iter().map(|r| r.claim_name.clone()).collect(),
                undecided: requested.iter().map(|r| r.claim_name.clone()).collect(),
                ..Default::default()
            },
        };
        let claims_owed = (unapproved && client_owed)
            || self
                .disclosure_owed(profile, requested, &disclosure)
                .await?;
        Ok(StandingDecisions {
            disclosure: Some(disclosure),
            claims_owed,
            client_owed,
            own_use: None,
        })
    }

    /// Whether the holder's recorded consent of `profile` to `client` leaves
    /// the admitted request uncovered: its scopes for its resource, every
    /// required claim the client asks for, and a decision on every claim it
    /// asks for, shared or refused (a claim asked for the first time needs
    /// one; one refused before is not asked again). Only the holder's own
    /// grant covers it; the client's registration, an integration or an
    /// empty claim list never does (authz/consent-flow.md, holder consent
    /// authority).
    async fn consent_owed(
        &self,
        held: Option<&sid_core::models::ConsentRecord>,
        client: &OAuth2Client,
        profile: ProfileId,
        admitted: &Admitted,
    ) -> Result<bool, AuthorizationError> {
        // The whole request, not only its name: a grant of another claim type
        // or a sharing mode the request no longer admits does not cover it.
        let required: Vec<&ClaimRequest> = admitted
            .requested(client)
            .iter()
            .filter(|r| r.level == ClaimLevel::Required)
            .collect();
        let Some(consent) = held else {
            return Ok(true);
        };
        if !consent.covers(
            admitted.target.resource_id(),
            &admitted.validated.scopes,
            &required,
        ) {
            return Ok(true);
        }
        // Refused, or shared as the request admits it; a grant re-enabled
        // without a value, of another type, or in a mode the request no
        // longer admits is not yet decided for it.
        // A site's entry owes a review only for what its site signed now: a
        // claim disclosed before is reviewed with the whole replacement when
        // one is owed, never a reason for one by itself.
        let asked = match &admitted.site_request {
            Some(signed) => signed
                .iter()
                .filter(|r| provable(r, admitted.verifiable))
                .cloned()
                .collect(),
            None => admitted.review_requests(client, super::consent::held_grants(Some(consent))),
        };
        let undecided: Vec<ClaimRequest> = asked
            .into_iter()
            .filter(|request| matches!(standing(Some(consent), request), GrantStanding::Undecided))
            .collect();
        if undecided.is_empty() {
            return Ok(false);
        }
        // A claim the Profile has no value for offers no choice, so it needs
        // no decision until a value exists; its absence is not a refusal.
        // The Profile is read only here, where that changes the answer.
        let values = self.current_values(profile).await?;
        Ok(undecided
            .iter()
            .any(|request| sid_core::models::consent::disclosed_for(request, &values).is_some()))
    }

    /// How the holder's consent `held` to a site's client answers the site's
    /// signed request `requested` at an issuer without an owner of its
    /// Profiles' evidence: there is no approved disclosure to read, and no
    /// verification is presented ([`provable`]), so one is told only as
    /// declined where the holder refused it.
    fn site_disclosure(
        held: Option<&sid_core::models::ConsentRecord>,
        requested: &[ClaimRequest],
    ) -> super::SiteDisclosure {
        let mut answer = super::SiteDisclosure {
            requested: requested.iter().map(|r| r.claim_name.clone()).collect(),
            ..Default::default()
        };
        for request in requested {
            let name = request.claim_name.clone();
            match standing(held, request) {
                GrantStanding::Approved if provable(request, false) => answer.presented.push(name),
                // The holder's explicit refusal, told apart from a claim
                // without a value or never decided.
                GrantStanding::Refused if request.level != ClaimLevel::Required => {
                    answer.declined.push(name);
                }
                _ => answer.undecided.push(name),
            }
        }
        answer
    }

    /// `request` admitted for `session`: the client's and the request's
    /// assurance judged against the session, the request validated and its
    /// target resolved. `kept` is the site's request an operation already
    /// verified when its review began, with what else it named: its
    /// continuation decides on exactly that one, while the site's admission
    /// is judged again with the client.
    async fn admit(
        &self,
        client: &OAuth2Client,
        issuer: &OidcIssuer,
        session: &Session,
        request: OAuth2AuthorizeRequest,
        kept: Option<KeptSiteRequest<'_>>,
    ) -> Result<Admitted, AuthorizationError> {
        let profile_id = session.profile_id;
        // Every authorization is judged, over an existing session too: the
        // requirements the policy states for this client now, with the
        // client's own and the level the relying party asks for, each only
        // strengthening.
        let acr = request.acr_values.as_deref().and_then(requested_acr);
        // With the account's own enabled protection: a session admitted
        // before its second factor was enabled authorizes no code without it.
        let requirements = self
            .login_requirements(Some(&request.client_id))
            .await?
            .with_client(client, acr)
            .for_profile(self.storage.as_ref(), profile_id)
            .await?;
        match requirements.decide(session, Timestamp::now()) {
            LoginDecision::Allow { audited } => {
                if !audited.is_empty() {
                    info!(
                        client = %request.client_id,
                        unmet = ?audited,
                        "Login requirements unmet, allowed by audit enforcement"
                    );
                }
            }
            LoginDecision::StepUp(unmet) => {
                info!(
                    client = %request.client_id,
                    session_acr = ?session.assurance_at(Timestamp::now()),
                    session_amr = ?session.amr,
                    ?unmet,
                    "Authorize: step-up required"
                );
                return Err(AuthorizationError::StepUp(unmet));
            }
        }

        let asked = sid_authn::oauth2::AuthorizeRequest {
            client_id: request.client_id,
            redirect_uri: request.redirect_uri,
            response_type: request.response_type,
            scope: request.scope,
            state: request.state,
            code_challenge: request.code_challenge,
            code_challenge_method: request.code_challenge_method,
            nonce: request.nonce,
        };
        let validated = self.oauth2.validate_authorize_request(client, &asked)?;
        // A site's entry is decided on exactly what its site signed for this
        // request: verified now, or as its operation verified it before the
        // review. Whether the holder meets what it requires is decided once
        // the holder decided, before any Binding exists (see `issue`).
        let (site_request, held_disclosure, requested_invitation, site_not_after) = match kept {
            Some(kept) if client.participant_admission.is_some() => (
                Some(kept.claims.to_vec()),
                kept.held_disclosure,
                kept.invitation,
                None,
            ),
            _ => match site_disclosure_request(
                issuer,
                client,
                &validated,
                request.claims.as_deref(),
            )? {
                Some(signed) => (
                    Some(signed.claims.iter().map(ClaimRequest::from).collect()),
                    signed.held_disclosure,
                    signed.invitation.map(|invitation| RequestedInvitation {
                        invitation,
                        request: signed.digest(),
                    }),
                    Some(signed.not_after),
                ),
                None => (None, None, None, None),
            },
        };
        // A verification is presented only as the source's signed statement:
        // where this source makes none, a required one cannot be met and is
        // refused here, before any review, decision or grant. The signed
        // request itself is kept as signed; what cannot be proven is only
        // not offered for review nor presented.
        let verifiable = self.evidence_owner(issuer).is_some();
        if site_request.as_deref().is_some_and(|requested| {
            requested
                .iter()
                .any(|r| !provable(r, verifiable) && r.level == ClaimLevel::Required)
        }) {
            info!(client = %client.client_id, "a required verification cannot be presented");
            return Err(AuthorizeError::AccessDenied.into());
        }
        // Before consent, a code or a Binding: the request is valid, so the
        // refusal goes to its verified callback.
        self.refuse_if_held_back(issuer, session.profile_id).await?;
        // The code is bound to the resource its tokens will be for.
        let target = self
            .select_target(issuer, client, &request.resource)
            .await?;
        Ok(Admitted {
            fence: requirements.fence,
            validated,
            target,
            site_request,
            held_disclosure,
            requested_invitation,
            accepts: None,
            site_not_after,
            verifiable,
        })
    }

    /// The code `session` grants for the `admitted` request, carrying the
    /// session's authentication. Stored on its own, or, for `operation`, by
    /// completing that operation, which issues at most one code. It commits
    /// only while the policy it was judged under holds. `checked` are the
    /// presented values' openings and the confirmations' places without
    /// value, as the holder's client checked them. `standing` leaves nothing
    /// of the request open: how the holder's decisions answer a site's, every
    /// required claim of it included ([`Self::standing_decisions`]), or what
    /// it covers as the organization's own use.
    async fn issue(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        session: &Session,
        admitted: Admitted,
        standing: &StandingDecisions,
        operation: Option<AuthorizationOperationId>,
        (openings, attested): (
            &[sid_core::models::binding_disclosure::FieldOpening],
            &[sid_core::models::binding_disclosure::FieldInclusion],
        ),
    ) -> Result<OAuth2AuthorizeResponse, AuthorizationError> {
        let profile_id = session.profile_id;
        let offered = offered_request(issuer, client, &admitted);
        let Admitted {
            fence,
            validated,
            target,
            requested_invitation,
            accepts,
            ..
        } = admitted;
        let (raw_code, mut auth_code) = self
            .oauth2
            .generate_auth_code(
                profile_id,
                &validated,
                target.resource_id(),
                session.grant_authentication(),
            )
            .map_err(|e| {
                tracing::error!(error = %e, "generate authorization code");
                AuthorizationError::Internal
            })?;
        auth_code.own_use = standing.own_use;
        // Accepted once the client redeems the code, not by its issue.
        auth_code.invitation = accepts;
        // Made now, while the session that authorizes the code stands, and
        // kept with the code: its redemption carries it and nothing else
        // does.
        auth_code.presentation = self
            .presentation_for(
                issuer,
                client,
                profile_id,
                &validated,
                (standing.disclosure.as_ref(), openings, attested),
                offered.as_ref(),
            )
            .await?;
        // Beside a presentation, this site's own enrollment: where a recipient
        // with no connection to this organization reads its status. It only
        // points there, so an unread enrollment leaves the recipient its own
        // connections rather than refusing the sign-in.
        if auth_code.presentation.is_some() {
            auth_code.issuer_site = self.storage.site_enrollment().await.unwrap_or_else(|e| {
                tracing::warn!(error = %e, "the site's enrollment is not read");
                None
            });
            if let Some(requested) = &requested_invitation {
                // Boxed: few entries name an invitation, and every
                // authorization would carry the state of confirming one.
                auth_code.invitation_confirmation =
                    Box::pin(self.invitation_confirmation((client, issuer), profile_id, requested))
                        .await;
            }
        }
        let mut ctx = MutationContext::from(AuditEntry::user(
            profile_id.to_string(),
            "auth_code.create",
            auth_code.client_id.clone(),
        ))
        .for_purpose(sid_core::models::MutationPurpose::SignIn);
        if let Some(fence) = fence {
            ctx = ctx.fenced_by(fence);
        }
        let stored = match operation {
            None => self.storage.create_auth_code(&auth_code, ctx).await,
            Some(id) => match self
                .storage
                .complete_authorization_operation(id, Some(&auth_code), Timestamp::now(), ctx)
                .await
            {
                Ok(CompletionOutcome::Completed) => Ok(()),
                // Completed meanwhile (a concurrent continuation issued its
                // one code) or expired: no second code.
                Ok(CompletionOutcome::NotDecided) => return Err(AuthorizationError::NotWaiting),
                Err(e) => Err(e),
            },
        };
        match stored {
            Ok(()) => {}
            Err(SidError::Fenced(_)) => return Err(AuthorizationError::PolicyChanged),
            // The authorizing session ended (a logout) before the code was
            // stored: the user is signed out, not facing a server failure.
            Err(SidError::NotFound(_)) => return Err(AuthorizationError::SessionEnded),
            Err(e) => return Err(e.into()),
        }
        info!(
            "Issued auth code for profile {} → client {}",
            profile_id, auth_code.client_id
        );
        Ok(OAuth2AuthorizeResponse {
            state: validated.state,
            result: Some(o_auth2_authorize_response::Result::AuthorizationCode(
                raw_code,
            )),
        })
    }

    /// The typed RPC's authorization: the installation session `verified`
    /// stands for authorizes `request`, while it may authorize and is fresh
    /// enough for the request's `max_age` or `prompt`. It passes the same
    /// consent gate as the browser endpoint and cannot hold a decision: a
    /// request no current consent covers, or one with `prompt=consent`, is
    /// [`AuthorizationError::ConsentRequired`].
    pub async fn authorize_session(
        &self,
        sign_in: &SignIn,
        verified: &Verified,
        client: &OAuth2Client,
        issuer: &OidcIssuer,
        request: OAuth2AuthorizeRequest,
    ) -> Result<OAuth2AuthorizeResponse, AuthorizationError> {
        // Only the IdP session's own token: an application's session never
        // authorizes codes for other clients.
        verified.require_installation()?;
        let prompt = Prompt::parse(request.prompt.as_deref())?;
        let now = Timestamp::now();
        let session_id = SessionId::parse(&verified.claims.sid).map_err(|e| {
            tracing::error!(error = %e, "read session id of a verified token");
            AuthorizationError::Internal
        })?;
        // An ended session, and one authenticated too long ago, answer
        // alike: sign in again.
        let session = self
            .storage
            .get_session(session_id)
            .await?
            .filter(|session| session.profile_id == verified.caller.profile_id)
            .filter(|session| sign_in.authorizes(session, now))
            .filter(|session| {
                prompt
                    .authenticated_after(request.max_age, now)
                    .is_none_or(|after| session.authenticated_at >= after)
            })
            .ok_or(AuthorizationError::SessionEnded)?;
        match self
            .authorize_with(client, issuer, &session, request, prompt.consent())
            .await?
        {
            Authorized::Code(answer) => Ok(answer),
            // Presented values come only from the holder's client, through
            // the consent interaction: this call cannot hold one.
            Authorized::ConsentOwed(_) | Authorized::PresentationOwed(_) => {
                Err(AuthorizationError::ConsentRequired)
            }
        }
    }

    /// Store `operation`, owed the holder's decision, for its review: the
    /// browser's consent page or an embedding host in the same process then
    /// reviews and decides it, and [`Self::continue_operation`] issues its
    /// code.
    pub async fn hold_for_consent(
        &self,
        operation: &AuthorizationOperation,
    ) -> Result<AuthorizationOperationId, AuthorizationError> {
        let ctx = MutationContext::from(AuditEntry::user(
            operation.profile_id.to_string(),
            "authorization_operation.create",
            operation.client_id.clone(),
        ))
        .for_purpose(sid_core::models::MutationPurpose::SignIn);
        self.storage
            .create_authorization_operation(operation, ctx)
            .await?;
        Ok(operation.id)
    }

    /// The issuer and client of the authorization operation `id` that the
    /// continuation of `client_id` at the issuer routed by `handle` names:
    /// the operation is this issuer's and this client's and has not expired,
    /// and its client is still established with its redirect URI. Read only:
    /// whether a browser may review or continue it is its session's matter,
    /// judged where it does. Anything else is
    /// [`AuthorizationError::NotWaiting`].
    async fn operation_context(
        &self,
        handle: &str,
        client_id: &str,
        id: AuthorizationOperationId,
        addressed: Option<&AddressedIssuer>,
    ) -> Result<(OAuth2Client, OidcIssuer), AuthorizationError> {
        let refused = || AuthorizationError::NotWaiting;
        let operation = self
            .storage
            .authorization_operation(id)
            .await?
            .filter(|op| op.client_id == client_id && !op.is_expired_at(Timestamp::now()))
            .ok_or_else(refused)?;
        let resource = self
            .storage
            .get_protected_resource(operation.resource_id)
            .await?
            .ok_or_else(refused)?;
        let request = operation_request(&operation, handle, &resource);
        let (client, issuer) = self
            .authorize_client(&request, addressed)
            .await
            .map_err(|_| refused())?;
        if operation.issuer_id != issuer.id {
            return Err(refused());
        }
        Ok((client, issuer))
    }

    /// Continue the decided operation `id` at `issuer`, the issuer whose
    /// endpoint the browser returned to, with `session`, the browser's IdP
    /// session (authz/consent-flow.md, resume at the issuer). Only the
    /// session that reviewed it continues it. The issuer, client, redirect,
    /// assurance and current consent are judged again now: an approval saved
    /// before a revocation or a policy change revives nothing. An approval
    /// issues its one code by completing the operation; a denial completes
    /// it with none, and so does an approval of the client alone whose
    /// recipient's approved disclosure is still to be presented: that
    /// operation is [`BrowserAuthorization::Consent`]. Anything else is [`AuthorizationError::NotWaiting`],
    /// the same for every cause.
    pub async fn continue_operation(
        &self,
        sign_in: &SignIn,
        issuer: &OidcIssuer,
        session: Option<Session>,
        id: AuthorizationOperationId,
    ) -> Result<Continuation, AuthorizationError> {
        let now = Timestamp::now();
        let operation = self
            .storage
            .authorization_operation(id)
            .await?
            .filter(|op| op.issuer_id == issuer.id)
            .ok_or(AuthorizationError::NotWaiting)?;
        let session = session
            .filter(|s| s.id == operation.session_id && s.profile_id == operation.profile_id)
            .filter(|s| sign_in.authorizes(s, now))
            .ok_or(AuthorizationError::NotWaiting)?;
        let resource = self
            .storage
            .get_protected_resource(operation.resource_id)
            .await?
            .ok_or(AuthorizationError::NotWaiting)?;
        let request = operation_request(&operation, &issuer.handle.to_string(), &resource);
        // An inactive client or a redirect no longer registered is answered
        // by no redirect at all (RFC 6749 §4.1.2.1).
        let (client, issuer) = self.authorize_client(&request, None).await?;
        let continuation = |outcome| Continuation {
            client_id: operation.client_id.clone(),
            redirect_uri: operation.redirect_uri.clone(),
            state: operation.state.clone(),
            outcome,
        };
        match operation.status {
            AuthorizationStatus::Denied => {
                let ctx = MutationContext::from(AuditEntry::user(
                    session.profile_id.to_string(),
                    "authorization_operation.deny",
                    operation.client_id.clone(),
                ))
                .for_purpose(sid_core::models::MutationPurpose::SignIn);
                match self
                    .storage
                    .complete_authorization_operation(id, None, now, ctx)
                    .await?
                {
                    CompletionOutcome::Completed => Ok(continuation(BrowserAuthorization::Denied)),
                    CompletionOutcome::NotDecided => Err(AuthorizationError::NotWaiting),
                }
            }
            AuthorizationStatus::Approved | AuthorizationStatus::Presented
                if operation.completable_at(now) =>
            {
                // The values presented and the confirmations without value,
                // as the holder's client checked them when it approved or
                // presented.
                let checked = match &operation.decision {
                    Some(
                        sid_core::models::AuthorizationDecision::Approve {
                            presented,
                            attested,
                            ..
                        }
                        | sid_core::models::AuthorizationDecision::Present {
                            presented,
                            attested,
                        },
                    ) => (presented.as_slice(), attested.as_slice()),
                    _ => (&[][..], &[][..]),
                };
                // As decided: an invitation declined, or never asked while it
                // was owed, is neither confirmed nor accepted.
                let invited = operation
                    .decision
                    .as_ref()
                    .is_some_and(|decided| decided.confirms_invitation());
                // A site's request continues as its operation verified and
                // reviewed it.
                let mut admitted = self
                    .admit(
                        &client,
                        &issuer,
                        &session,
                        request,
                        operation
                            .site_request
                            .as_deref()
                            .map(|claims| KeptSiteRequest {
                                claims,
                                held_disclosure: operation.held_disclosure,
                                invitation: operation.requested_invitation.filter(|_| invited),
                            }),
                    )
                    .await?;
                admitted.accepts = operation.invitation.filter(|_| invited);
                // The fields the holder reviewed are released as decided. A
                // page that showed none leaves them to the organization's own
                // use where the application is one it operates.
                let reviewed = !operation.claim_requests.is_empty();
                let own = if reviewed {
                    None
                } else {
                    self.own_use_decisions((&client, &issuer), session.profile_id, &admitted)
                        .await?
                };
                // Otherwise the consent the decision committed, as the kept
                // snapshot of an outside identity still supports it.
                let standing = match own {
                    Some(standing) => standing,
                    None => {
                        self.holder_decisions((&client, &issuer), session.profile_id, &admitted)
                            .await?
                            .1
                    }
                };
                // The holder reviewed the site's request: one refusing what
                // it requires is answered with access_denied, before any
                // Binding exists.
                if reviewed
                    && let (Some(requested), Some(answer)) =
                        (&admitted.site_request, &standing.disclosure)
                    && requested.iter().any(|r| {
                        r.level == ClaimLevel::Required && answer.undecided.contains(&r.claim_name)
                    })
                {
                    info!(
                        client = %client.client_id,
                        "a required claim of the site's request is not approved"
                    );
                    return Err(AuthorizeError::AccessDenied.into());
                }
                if standing.claims_owed || standing.client_owed {
                    return Err(AuthorizationError::NotWaiting);
                }
                // The holder admitted the client alone, on a page that showed
                // no field: what the approved disclosure answers is now
                // presented by the holder's client in an operation of its
                // own, which ends when this one would have.
                if !reviewed
                    && operation.status == AuthorizationStatus::Approved
                    && self
                        .presentation_owed(
                            (&client, &issuer),
                            session.profile_id,
                            &admitted,
                            standing.disclosure.as_ref(),
                        )
                        .await?
                {
                    let mut next = Self::held_operation(
                        &admitted,
                        (&issuer, &session, operation.acr_values.clone()),
                        Vec::new(),
                        AuthorizationStatus::AwaitingPresentation,
                    );
                    next.expires_at = next.expires_at.min(operation.expires_at);
                    // Held first and named only once this one completed: a
                    // concurrent continuation completes nothing and names
                    // none.
                    let next = self.hold_for_consent(&next).await?;
                    let ctx = MutationContext::from(AuditEntry::user(
                        session.profile_id.to_string(),
                        "authorization_operation.present",
                        operation.client_id.clone(),
                    ))
                    .for_purpose(sid_core::models::MutationPurpose::SignIn);
                    return match self
                        .storage
                        .complete_authorization_operation(id, None, now, ctx)
                        .await?
                    {
                        CompletionOutcome::Completed => {
                            Ok(continuation(BrowserAuthorization::Consent {
                                operation: next,
                            }))
                        }
                        CompletionOutcome::NotDecided => Err(AuthorizationError::NotWaiting),
                    };
                }
                let answer = self
                    .issue(
                        (&client, &issuer),
                        &session,
                        admitted,
                        &standing,
                        Some(id),
                        checked,
                    )
                    .await?;
                self.storage.touch_session(session.id, now).await?;
                Ok(continuation(BrowserAuthorization::Answer(answer)))
            }
            _ => Err(AuthorizationError::NotWaiting),
        }
    }

    /// The session `session_id` of `profile` while it still stands and its
    /// authentication satisfies the installation's current sign-in policy
    /// for that Profile, with the account's own enabled protection; `None`
    /// for another Profile's session, an ended or expired one, and one below
    /// the policy now. Judged at every read: nothing is renewed by it.
    pub async fn standing_session(
        &self,
        profile: ProfileId,
        session_id: SessionId,
    ) -> Result<Option<Session>, AuthorizationError> {
        // A session that ended is no longer stored; one past its time is
        // not live either.
        let Some(session) = self
            .storage
            .get_session(session_id)
            .await?
            .filter(|session| session.profile_id == profile && !session.is_expired())
        else {
            return Ok(None);
        };
        // Judged again at the read: a policy tightened or a second factor
        // enabled since the sign-in leaves the session insufficient.
        let requirements = self
            .login_requirements(None)
            .await?
            .for_profile(self.storage.as_ref(), profile)
            .await?;
        Ok(match requirements.decide(&session, Timestamp::now()) {
            LoginDecision::Allow { .. } => Some(session),
            LoginDecision::StepUp(_) => None,
        })
    }
}

/// The browser endpoint's authorization requests kept while the user signs
/// in.
pub struct Authorizations {
    continuations: ChallengeStore<PendingAuthorization>,
}

impl Authorizations {
    pub fn new(
        ceremonies: Arc<dyn sid_plugin::CeremonyStateStore>,
        keys: Arc<dyn sid_keys::KeyManager>,
    ) -> Self {
        Self {
            continuations: ChallengeStore::new(
                ceremonies,
                keys,
                "authorize-continuation",
                CONTINUATION_TTL,
            ),
        }
    }

    /// The browser endpoint's answer to `pending` with `session`, the
    /// browser's IdP session. The client is established first; then the
    /// session must authorize, be fresh enough for `prompt=login` /
    /// `max_age`, and have had any interaction `prompt` asks for. Otherwise
    /// the user signs in and the request is kept, unless `prompt=none`
    /// forbids it.
    pub async fn browser(
        &self,
        oauth: &OAuth,
        sign_in: &SignIn,
        session: Option<Session>,
        pending: PendingAuthorization,
    ) -> Result<BrowserAuthorization, AuthorizationError> {
        let request = pending.request();
        // The endpoint's own path named the issuer the request was kept for.
        let (client, issuer) = oauth.authorize_client(&request, None).await?;
        let prompt = Prompt::parse(pending.prompt.as_deref())?;
        let now = Timestamp::now();
        let after = prompt.authenticated_after(pending.max_age, pending.arrived_at);
        let session = session.filter(|session| {
            sign_in.authorizes(session, now)
                && after.is_none_or(|after| session.authenticated_at >= after)
        });
        let selection_owed = prompt.select_account() && !pending.account_offered;
        match session {
            Some(session) if !selection_owed => {
                if !prompt.none()
                    && !pending.invite_entered
                    && oauth
                        .invite_entry_owed((&client, &issuer), &session, &pending)
                        .await?
                {
                    return self.sign_in_first(prompt, pending).await;
                }
                match oauth
                    .authorize_with(&client, &issuer, &session, request, prompt.consent())
                    .await
                {
                    Ok(Authorized::Code(answer)) => {
                        // Only an accepted use counts as activity.
                        oauth.storage.touch_session(session.id, now).await?;
                        Ok(BrowserAuthorization::Answer(answer))
                    }
                    // The user decides on the consent page, unless no page
                    // may be shown (OIDC Core 1.0 §3.1.2.6).
                    Ok(Authorized::ConsentOwed(_)) if prompt.none() => {
                        Ok(BrowserAuthorization::NoInteraction("consent_required"))
                    }
                    // The consent stands: the holder's client presents its
                    // values on the authority's own page, which shows
                    // nothing and asks for nothing, so `prompt=none` allows
                    // it too.
                    Ok(
                        Authorized::ConsentOwed(operation)
                        | Authorized::PresentationOwed(operation),
                    ) => Ok(BrowserAuthorization::Consent {
                        operation: oauth.hold_for_consent(&operation).await?,
                    }),
                    // Below the level or methods the client requires: the
                    // user authenticates further (OIDC Core 1.0 §3.1.2.3). So
                    // does one whose entry did not bring what the application
                    // requires: the next one asks for it.
                    Err(AuthorizationError::StepUp(_) | AuthorizationError::EntryLacksClaim(_)) => {
                        self.sign_in_first(prompt, pending).await
                    }
                    Err(e) => Err(e),
                }
            }
            _ => self.sign_in_first(prompt, pending).await,
        }
    }

    /// Keep `pending` for the sign-in page to return to, or, under
    /// `prompt=none`, the error that says an interaction is needed.
    async fn sign_in_first(
        &self,
        prompt: Prompt,
        mut pending: PendingAuthorization,
    ) -> Result<BrowserAuthorization, AuthorizationError> {
        if prompt.none() {
            return Ok(BrowserAuthorization::NoInteraction("login_required"));
        }
        // The sign-in page offers account selection; the continued request
        // does not ask for it again. Consent is never decided there: it is
        // the consent page's recorded decision.
        pending.account_offered |= prompt.select_account();
        // An entry of this sign-in asks for the invite the request names.
        pending.invite_entered = true;
        Ok(BrowserAuthorization::SignIn {
            reference: self.keep(&pending).await?,
        })
    }

    /// Keep `pending` under a fresh random reference.
    pub async fn keep(&self, kept: &PendingAuthorization) -> Result<String, AuthorizationError> {
        let mut bytes = [0u8; 32];
        rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut bytes)
            .map_err(|_| AuthorizationError::RandomUnavailable)?;
        let reference = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        self.continuations
            .insert(&bytes.as_slice().into(), kept)
            .await?;
        Ok(reference)
    }

    /// The request kept under `reference`, taken: a reference continues once.
    pub async fn take(
        &self,
        reference: &str,
    ) -> Result<Option<PendingAuthorization>, AuthorizationError> {
        match super::reference_key(reference) {
            Some(key) => Ok(self.continuations.take(&key).await?),
            None => Ok(None),
        }
    }

    /// The context of the request `authorization_request` continues
    /// (`<issuer>/oauth2/authorize?client_id=..&request_uri=..`): its issuer
    /// and its client's name. The continuation names what this issuer holds
    /// for the browser: a request kept while the user signs in, or the
    /// authorization operation the user reviews once signed in. Either is
    /// read, not taken, and must belong to that issuer, at its canonical
    /// URL, and to that client, which must be active with the request's
    /// redirect URI registered; a call `addressed` to an issuer by its path
    /// must name the same one. Anything else is
    /// [`AuthorizationError::NotWaiting`], the same for every cause.
    ///
    /// With `browser`, the live session the sign-in page's cookie names at
    /// this issuer: when that session would authorize the kept request
    /// except for its unmet login requirements, the context offers the
    /// step-up that can meet them, with the session's CSRF token. Without a
    /// live session, nothing about its factors is answered.
    pub async fn sign_in_context(
        &self,
        oauth: &OAuth,
        authorization_request: &str,
        addressed: Option<&AddressedIssuer>,
        browser: Option<BrowserProbe<'_>>,
    ) -> Result<ReadContext, AuthorizationError> {
        let named = named(oauth, authorization_request).await?;
        let (client, issuer, kept) = match named.request_uri.strip_prefix(OPERATION_URI_PREFIX) {
            Some(operation) => {
                let id = AuthorizationOperationId::parse(operation)
                    .map_err(|_| AuthorizationError::NotWaiting)?;
                let (client, issuer) = oauth
                    .operation_context(&named.handle, &named.client_id, id, addressed)
                    .await?;
                if !at_issuer(authorization_request, &issuer) {
                    return Err(AuthorizationError::NotWaiting);
                }
                // A decided operation was authorized by a session already:
                // there is nothing left to step up for.
                (client, issuer, None)
            }
            None => {
                let (_, kept, client, issuer) =
                    self.kept(oauth, authorization_request, addressed).await?;
                (client, issuer, Some(kept))
            }
        };
        let step_up = match (browser, kept) {
            (Some(browser), Some(kept)) => step_up_offer(oauth, &client, &kept, browser).await?,
            _ => None,
        };
        // With the issuer the request was checked at: the branches depend on
        // the page asking and the host serving it, so the server that answers
        // the page names them for that issuer.
        let federation_button = Some(client.show_federation_button);
        let context = SignInContext {
            issuer: issuer.canonical_url.clone(),
            client_name: client.client_name.clone(),
            step_up,
            admitted_branches: Vec::new(),
            // The page's pending sign-in is the page server's to name: it
            // holds the cookie this read does not see.
            pending_sign_in: None,
            registration_url: None,
        };
        Ok(ReadContext {
            context,
            issuer,
            client: Some(client),
            federation_button,
        })
    }

    /// What the kept request `authorization_request` continues asks of the
    /// sign-in now, checked as [`Self::sign_in_context`] checks it and read,
    /// not taken.
    pub async fn sign_in_requirements(
        &self,
        oauth: &OAuth,
        authorization_request: &str,
    ) -> Result<SignInRequirements, AuthorizationError> {
        let (_, kept, client, issuer) = self.kept(oauth, authorization_request, None).await?;
        // The resource the request's tokens will be for, selected as its
        // code will be (the client's default when it names none): one use
        // per client and resource.
        let target = oauth
            .select_target(&issuer, &client, &kept.resource)
            .await?;
        let use_scope = super::own_application::use_of(&client.client_id, target.resource_id());
        let invitation = match kept.named_invite() {
            Some(named) if kept.reads_acceptance(&issuer, &client, &target) => {
                oauth.invite_to_confirm(&client, &named).await?
            }
            _ => None,
        };
        // Exactly the client's registered requests: an ordinary scope asks
        // for its claims in the issuer's OIDC answer, never for a value in
        // the Binding presentation.
        Ok(SignInRequirements {
            claims: client.claim_requests,
            use_scope: Some(use_scope),
            invitation,
            ..kept.sign_in_requirements(Timestamp::now())
        })
    }

    /// The user declined to sign in for the kept request
    /// `authorization_request` continues: the request is checked as
    /// [`Self::sign_in_context`] checks it and taken, so it continues no
    /// further and a repeat is refused; the answer tells its client.
    pub async fn decline(
        &self,
        oauth: &OAuth,
        authorization_request: &str,
    ) -> Result<Declined, AuthorizationError> {
        let (reference, kept, _, issuer) = self.kept(oauth, authorization_request, None).await?;
        if self.take(&reference).await?.is_none() {
            return Err(AuthorizationError::NotWaiting);
        }
        Ok(Declined {
            redirect_uri: kept.redirect_uri,
            issuer: issuer.canonical_url,
            state: kept.state,
        })
    }

    /// The kept request `authorization_request` continues, read, with its
    /// reference, established client and issuer; see [`Self::sign_in_context`].
    async fn kept(
        &self,
        oauth: &OAuth,
        authorization_request: &str,
        addressed: Option<&AddressedIssuer>,
    ) -> Result<(String, PendingAuthorization, OAuth2Client, OidcIssuer), AuthorizationError> {
        let refused = || AuthorizationError::NotWaiting;
        let Named {
            handle,
            client_id,
            request_uri,
        } = named(oauth, authorization_request).await?;
        let reference = request_uri
            .strip_prefix(REQUEST_URI_PREFIX)
            .ok_or_else(refused)?;
        let key = super::reference_key(reference).ok_or_else(refused)?;
        let kept = self
            .continuations
            .read(&key)
            .await?
            .filter(|kept| kept.client_id() == client_id && kept.issuer_handle() == handle.as_str())
            .ok_or_else(refused)?;
        let (client, issuer) = oauth
            .authorize_client(&kept.request(), addressed)
            .await
            .map_err(|_| refused())?;
        if !at_issuer(authorization_request, &issuer) {
            return Err(refused());
        }
        Ok((reference.to_owned(), kept, client, issuer))
    }
}

/// A kept request's sign-in context as its issuer read it.
pub struct ReadContext {
    /// The context, its branches and the application's registration page
    /// still to be named for the page.
    pub context: SignInContext,
    /// The issuer the request was checked at.
    pub issuer: OidcIssuer,
    /// The client the request is of; `None` for a sign-in that is not an
    /// application's.
    pub client: Option<OAuth2Client>,
    /// Whether the asking entry presents the federated entry as its own way
    /// in beside the local sign-in, as its configuration sets; `None` where
    /// no configuration of that presentation exists, so every admitted way
    /// in is reported.
    pub federation_button: Option<bool>,
}

/// The sign-in page's live browser session at an issuer, with what judges
/// a step-up of it.
pub struct BrowserProbe<'a> {
    pub sign_in: &'a SignIn,
    pub factors: &'a crate::second_factor::SecondFactors,
    pub session: Session,
}

/// The step-up `browser`'s session may complete for the kept request
/// `kept` of `client`, judged as the browser endpoint judges it on return:
/// the session must authorize, be fresh enough for `prompt=login` /
/// `max_age` and owe no account selection; then only an unmet login
/// requirement is a step-up (OpenID Connect Core 1.0 §3.1.2.3). `None` when
/// a new sign-in is needed instead, or when the session already meets them.
async fn step_up_offer(
    oauth: &OAuth,
    client: &OAuth2Client,
    kept: &PendingAuthorization,
    browser: BrowserProbe<'_>,
) -> Result<Option<sid_proto::sid::v1::StepUpOffer>, AuthorizationError> {
    let BrowserProbe {
        sign_in,
        factors,
        session,
    } = browser;
    let now = Timestamp::now();
    let prompt = Prompt::parse(kept.prompt.as_deref())?;
    let after = prompt.authenticated_after(kept.max_age, kept.arrived_at);
    let selection_owed = prompt.select_account() && !kept.account_offered;
    if selection_owed
        || !sign_in.authorizes(&session, now)
        || after.is_some_and(|after| session.authenticated_at < after)
    {
        return Ok(None);
    }
    let Some(csrf) = session.browser_csrf.as_ref() else {
        return Ok(None);
    };
    let request = kept.request();
    let acr = request.acr_values.as_deref().and_then(requested_acr);
    let requirements = oauth
        .login_requirements(Some(&request.client_id))
        .await?
        .with_client(client, acr)
        .for_profile(oauth.storage.as_ref(), session.profile_id)
        .await?;
    let LoginDecision::StepUp(unmet) = requirements.decide(&session, now) else {
        return Ok(None);
    };
    let offered = factors
        .step_up_offer(sign_in, &session, &unmet)
        .await
        .map_err(|e| match e {
            crate::second_factor::SecondFactorError::Store(e) => AuthorizationError::Store(e),
            e => {
                tracing::error!(error = %e, "step-up offer");
                AuthorizationError::Internal
            }
        })?;
    Ok(
        offered.map(|allowed_methods| sid_proto::sid::v1::StepUpOffer {
            allowed_methods,
            browser_csrf: sid_authn::browser_session::BrowserCsrf::encode(csrf),
            enrollable_factors: Vec::new(),
        }),
    )
}

/// What a continuation URL names: the issuer its route reaches, the client
/// and the reference of what that issuer holds.
struct Named {
    /// The handle of the issuer the route reached.
    handle: String,
    client_id: String,
    request_uri: String,
}

/// What `authorization_request` names, its route resolved at `oauth`;
/// [`AuthorizationError::NotWaiting`] when it is no continuation of an
/// issuer here.
async fn named(oauth: &OAuth, authorization_request: &str) -> Result<Named, AuthorizationError> {
    let refused = || AuthorizationError::NotWaiting;
    let url = url::Url::parse(authorization_request).map_err(|_| refused())?;
    // What is held is held under the handle of the issuer the route reached.
    let route = authorization_route(&url).ok_or_else(refused)?;
    let handle = oauth
        .routed_issuer(route)
        .await?
        .ok_or_else(refused)?
        .handle
        .to_string();
    let mut client_id = None;
    let mut request_uri = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "client_id" => client_id = Some(value.into_owned()),
            "request_uri" => request_uri = Some(value.into_owned()),
            _ => {}
        }
    }
    match (client_id, request_uri) {
        (Some(client_id), Some(request_uri)) => Ok(Named {
            handle,
            client_id,
            request_uri,
        }),
        _ => Err(refused()),
    }
}

/// The issuer route of the authorization endpoint `url` addresses: the root
/// (`""`) for the root-addressed base issuer, the handle of `/i/<handle>`
/// for a scoped one; `None` for any other path.
fn authorization_route(url: &url::Url) -> Option<&str> {
    match url.path() {
        "/oauth2/authorize" => Some(""),
        path => path
            .strip_prefix("/i/")
            .and_then(|rest| rest.strip_suffix("/oauth2/authorize")),
    }
}

/// Whether a sign-in page's `continuation` addresses an issuer's
/// authorization endpoint: it is then an authorization request and nothing
/// else, checked in full, its refusal final.
pub fn is_authorization_request(continuation: &str) -> bool {
    url::Url::parse(continuation).is_ok_and(|url| authorization_route(&url).is_some())
}

/// Whether `authorization_request` is at `issuer`'s own canonical URL, not
/// the same path on another host.
fn at_issuer(authorization_request: &str, issuer: &OidcIssuer) -> bool {
    let at = format!("{}/oauth2/authorize", issuer.canonical_url);
    authorization_request.split('?').next() == Some(at.as_str())
}

#[cfg(test)]
mod tests;
