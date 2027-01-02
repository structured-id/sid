// SPDX-License-Identifier: AGPL-3.0-only
//! The OAuth endpoints of an installation's issuers, transport-free: the token
//! endpoint with every grant it serves (RFC 6749 authorization code, refresh
//! and client credentials, RFC 8628 device code, RFC 8693 token exchange),
//! the device authorization endpoint, introspection (RFC 7662) and revocation
//! (RFC 7009), and what they share with sign-in: the issuer a request
//! reaches, its client's authentication, the target resource, the issuer's
//! signer, the request's sender proof and the subject a token carries. A
//! host parses its transport into the typed requests and answers each
//! [`OAuthError`] in that transport.

use std::borrow::Cow;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::ExposeSecret;
use sid_authn::caller::CallerError;
use sid_authn::client_auth::{ClientAuthentication, ClientRefusal};
use sid_authn::dpop::DPopValidator;
use sid_authn::issuer::{IssuerRegistry, IssuerSigner};
use sid_authn::jwt::JwtService;
use sid_authn::login_policy::{LoginPolicySource, LoginRequirements};
use sid_authn::oauth2::{OAuth2Server, TokenError};
use sid_authn::resource::RequestTarget;
use sid_authn::revocation_cache::RevocationCache;
use sid_authn::revocation_cascade::RevocationCascadeService;
use sid_authn::subject::{SubjectRule, resolve_subject, subject_stands};
use sid_authn::target::{Requester, Target, TargetRefusal};
use sid_core::Error as SidError;
use sid_core::models::dpop::DPopBinding;
use sid_core::models::{
    CeremonyKey, DpopPolicy, MachineUser, OAuth2Client, OidcIssuer, OrgId, Profile, ProfileEmail,
    ProfileId, ProfilePhone, ProfileType, ResourceId, RevocationReason, SessionId,
};
use sid_plugin::cache::CacheBackend;
use sid_plugin::storage::StorageBackend;
use tracing::warn;

use crate::rate_limit::{RateLimitStats, RateLimiter};

mod accepted_invitation;
pub mod authorization;
pub mod claim_freshness;
pub mod consent;
pub mod device_approval;
pub mod end_session;
mod grants;
mod invitation_link;
mod own_application;
pub mod provider;
pub use grants::{ACCESS_TOKEN_TYPE, DEVICE_CODE_GRANT};
pub use invitation_link::{InvitationLink, LinkedRecipient};

/// Why an OAuth endpoint refused or failed a request. Each refusal names the
/// RFC 6749 §5.2 (or RFC 8628 §3.5, RFC 9449 §7.1) error the host answers
/// with; a failure of the installation carries its cause to the log only.
#[derive(Debug, thiserror::Error)]
pub enum OAuthError {
    /// A token endpoint refusal with `error`.
    #[error("{error:?}: {message}")]
    Token {
        error: TokenError,
        message: Cow<'static, str>,
    },
    /// The device polls faster than its `interval` seconds; it waits five
    /// more (RFC 8628 §3.5 `slow_down`).
    #[error("slow down")]
    SlowDown { interval: i32 },
    /// The client failed to authenticate (`invalid_client`); what failed
    /// goes to the log, never to the client.
    #[error("client authentication failed")]
    ClientRefused,
    /// The target resource is refused (RFC 8707 §2 `invalid_target`).
    #[error(transparent)]
    Target(TargetRefusal),
    /// A required parameter is missing (`invalid_request`).
    #[error("{0} is required")]
    MissingParameter(&'static str),
    /// The DPoP proof is not valid for the request (`invalid_dpop_proof`).
    #[error("invalid DPoP proof: {0}")]
    Dpop(String),
    /// A dependency the decision needs cannot answer now; the client
    /// retries.
    #[error("{what} unavailable: {cause}")]
    Unavailable { what: &'static str, cause: String },
    /// The caller's token could not be checked.
    #[error(transparent)]
    Caller(CallerError),
    /// The machine user exceeded its `rpm` token requests per minute.
    #[error("rate limit exceeded")]
    RateLimited { rpm: u32 },
    /// The login policy changed while the grant was committed; the client
    /// asks again.
    #[error("the login policy changed")]
    PolicyChanged,
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// A failure of this installation; its cause is in the log, not the
    /// refusal.
    #[error("internal error")]
    Internal,
}

impl OAuthError {
    /// A token endpoint refusal with `error` and `message`.
    pub fn token(error: TokenError, message: impl Into<Cow<'static, str>>) -> Self {
        Self::Token {
            error,
            message: message.into(),
        }
    }

    fn unavailable(what: &'static str, cause: impl std::fmt::Display) -> Self {
        Self::Unavailable {
            what,
            cause: cause.to_string(),
        }
    }
}

/// An internal failure of `operation`: logged with its cause.
fn internal(operation: &'static str, cause: impl std::fmt::Display) -> OAuthError {
    tracing::error!(operation, error = %cause, "internal failure");
    OAuthError::Internal
}

/// The store key of a random reference a page or URL carries back: its 32
/// bytes, which `reference` is the base64url text of. `None` for a text no
/// reference of this installation has.
fn reference_key(reference: &str) -> Option<CeremonyKey<'static>> {
    let bytes = URL_SAFE_NO_PAD.decode(reference).ok()?;
    (bytes.len() == 32).then(|| bytes.into())
}

/// This installation admits a federation site's client only while the
/// admission it was registered on still stands, verified again at each use
/// before the client's credential is spent.
impl sid_authn::client_auth::ClientAdmission<OAuthError> for OAuth {
    fn admit<'a>(
        &'a self,
        client: &'a OAuth2Client,
    ) -> impl std::future::Future<Output = Result<(), OAuthError>> + Send + 'a {
        self.check_site_evidence(client)
    }
}

/// A client the request does not authenticate, in this endpoint's
/// vocabulary: a malformed request `invalid_request`, a credential that
/// authenticates nobody `invalid_client` (RFC 6749 §5.2), an unreachable
/// replay record unavailable rather than success.
fn client_refusal(refusal: ClientRefusal) -> OAuthError {
    match refusal {
        ClientRefusal::Malformed => {
            OAuthError::token(TokenError::InvalidRequest, ClientRefusal::MALFORMED)
        }
        ClientRefusal::Refused => OAuthError::ClientRefused,
        ClientRefusal::ReplayRecordUnavailable(e) => {
            OAuthError::unavailable("client assertion replay record", e)
        }
    }
}

/// One sign-in of one of this installation's own Profiles at another
/// organization's installation, as its authorization request states it.
#[derive(Debug, Clone, Copy)]
pub struct PresentedSignIn<'a> {
    /// The Profile whose session authorizes the code.
    pub profile: ProfileId,
    /// The organization the issuer serves: the recipient.
    pub recipient: OrgId,
    /// The Profile's Binding to that organization: the token's subject.
    pub binding: sid_core::models::BindingId,
    /// The openings of the values presented, as the holder's client built
    /// and checked them, in ascending order of name: exactly the values of
    /// `disclosure`'s `presented`. The owner compares each with its own
    /// opening of the approved disclosure before it presents anything, and
    /// presents only these.
    pub openings: &'a [sid_core::models::binding_disclosure::FieldOpening],
    /// The places of the fields confirmed without their value, as the
    /// holder's client built and checked them, in ascending order of name:
    /// exactly the confirmations of `disclosure`'s `verified` that disclose
    /// no value. The owner compares each with its own opening of the
    /// approved disclosure and its confirmation before it presents anything.
    /// No value or salt.
    pub attested: &'a [sid_core::models::binding_disclosure::FieldInclusion],
    /// The request's `nonce`, never empty.
    pub challenge: &'a str,
    /// The request's exact `redirect_uri`.
    pub verifier_context: &'a str,
    /// What the holder decided for the recipient site's signed request; none
    /// for an entry by identity alone (no site request, or an empty one).
    /// The evidence owner presents it from the disclosure the holder last
    /// approved for this recipient, which it reads itself.
    pub disclosure: Option<&'a SiteDisclosure>,
    /// The site's verified request when it names the answer the site
    /// already holds: where the owner's approved answer is exactly that one,
    /// the presentation refers to it and carries no field (the openings and
    /// places are then empty); otherwise it presents as usual.
    pub offered: Option<&'a sid_fed::held_disclosure::HeldOffer>,
}

/// A site's request naming the answer it holds, asked of the owner of the
/// Profile's evidence before any field is prepared for the holder's client.
#[derive(Debug, Clone, Copy)]
pub struct HeldAnswerQuery<'a> {
    /// The Profile whose session authorizes the entry.
    pub profile: ProfileId,
    /// The organization the issuer serves: the recipient.
    pub recipient: OrgId,
    /// What the holder decided for the site's request.
    pub disclosure: &'a SiteDisclosure,
    /// Where the site's verified request derives its condition, and the
    /// condition it offers.
    pub offer: &'a sid_fed::held_disclosure::HeldOffer,
}

/// The version of an own Profile's fields the owner of its evidence holds
/// now, for a review of what a foreign recipient is asked to receive. The
/// owner keeps it in step with the Profile's values here, which the review
/// shows and the decision's commit checks again; the seal proves exactly
/// those values in this version.
#[derive(Debug, Clone)]
pub struct ReviewedSource {
    /// The owner's reference to that version, opaque here.
    pub source: Vec<u8>,
    /// Every claim the recipient's approved disclosure decides, with its
    /// conditions (a subscribed one preferring to stay subscribed), as the
    /// owner opened it: a review replaces that disclosure as a whole, so it
    /// shows them beside what the requesting client asks.
    pub kept: Vec<sid_core::models::consent::ClaimRequest>,
    /// The root of that version's field tree.
    pub root: [u8; 32],
    /// The opening at `root` of each value the version holds for the
    /// claims reviewed, which the holder's client checks before it approves
    /// presenting it.
    pub openings: Vec<sid_core::models::binding_disclosure::FieldOpening>,
    /// The claims whose value in this version the owner holds a standing
    /// confirmation event of: only these can be shared as a confirmation
    /// without the value or as a value with its verification. A value
    /// marked verified without such an event is shared as a bare value.
    pub confirmed: Vec<String>,
}

/// The recipient's approved disclosure a sign-in presents as it stands,
/// opened by the owner of its evidence for the holder's client: nothing of
/// the Profile now is read.
#[derive(Debug, Clone)]
pub struct HeldPresentation {
    /// The approved revision.
    pub revision: u64,
    /// The root of the version that revision was approved over.
    pub root: [u8; 32],
    /// The opening of each value asked for that the revision shares.
    pub shared: Vec<sid_core::models::binding_disclosure::FieldOpening>,
    /// The place of each field asked for that the revision confirms without
    /// its value, for the holder's client to build and check its path. No
    /// value or salt.
    pub attested: Vec<sid_core::models::binding_disclosure::FieldInclusion>,
}

/// An approval to seal: the holder's whole reviewed disclosure to one
/// foreign recipient, approved over one reviewed version.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalToSeal<'a> {
    pub profile: ProfileId,
    /// The organization that receives it.
    pub recipient: OrgId,
    /// The version the review showed ([`ReviewedSource::source`]).
    pub source: &'a [u8],
    /// Every reviewed claim with a value, approved with its value and mode
    /// or refused.
    pub approved: &'a [sid_core::models::ClaimGrant],
    /// The reviewed claims the version holds no value for: absent in the
    /// approved revision, neither shared nor refused, until a later review.
    pub absent: &'a [String],
    /// The approved claims the site's request asks for with their
    /// verification: each confirmation without the value, and each value
    /// asked with its verification. The owner seals them only where the
    /// source confirmed exactly the reviewed value.
    pub verified: &'a [String],
}

/// Why an approval was not sealed.
#[derive(Debug, thiserror::Error)]
pub enum SealRefused {
    /// The reviewed version is no longer the one the owner holds, or the
    /// approval does not match it: the review is stale.
    #[error("the reviewed version is no longer current: {0}")]
    Stale(String),
    /// The owner cannot seal now; the decision may be submitted again.
    #[error("the approval cannot be sealed now: {0}")]
    Unavailable(String),
}

/// How the recipient's approved disclosure answers its site's signed
/// request: names only, each in the request's order; the values are the
/// approved revision's.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SiteDisclosure {
    /// The claims whose value the holder approved as the request admits it.
    pub presented: Vec<String>,
    /// The optional claims of the site's request the holder explicitly
    /// declined: neither a missing value nor an undecided claim.
    pub declined: Vec<String>,
    /// Every claim the site's signed request names, values and
    /// verifications alike: a presentation transfers the whole approved
    /// disclosure only where this request names every claim that disclosure
    /// decides and it answers each as decided.
    pub requested: Vec<String>,
    /// The claims answered with the source's statement of their
    /// confirmation: a confirmation without the value (not in `presented`),
    /// or a value asked with its verification.
    pub verified: Vec<String>,
    /// The claims the approved revision does not answer: never decided, or
    /// decided for another type, form or sharing mode than the request
    /// admits. One reviewed without a value under the same conditions is
    /// answered by that absence and is not here.
    pub undecided: Vec<String>,
}

impl SiteDisclosure {
    /// The claims a proof carries evidence of, in ascending order: each
    /// value, and each confirmation without one.
    pub(crate) fn evidenced(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .presented
            .iter()
            .chain(
                self.verified
                    .iter()
                    .filter(|name| !self.presented.contains(name)),
            )
            .cloned()
            .collect();
        names.sort_unstable();
        names
    }

    /// Whether the holder's client opens or places anything for it.
    pub(crate) fn presents(&self) -> bool {
        !self.presented.is_empty() || !self.verified.is_empty()
    }
}

/// The recipient's approval in force, with how it answers one request.
pub(crate) struct ApprovedAnswer {
    pub(crate) held: sid_core::models::binding_disclosure::ApprovedBindingDisclosure,
    pub(crate) disclosure: SiteDisclosure,
}

/// Why no proof was made for a sign-in.
#[derive(Debug, thiserror::Error)]
pub enum PresentationRefused {
    /// The Profile may not be presented to this recipient now: nothing is
    /// authorized for it.
    #[error("the Profile is not presented to this recipient: {0}")]
    Denied(String),
    /// What the proof is made with cannot answer now; the request may be
    /// retried.
    #[error("the presentation cannot be made now: {0}")]
    Unavailable(String),
}

/// Makes the holder's proof of one of this installation's own Profiles for
/// one sign-in at another organization (a JWS in General JSON
/// Serialization, bound to the request's `nonce` and exact `redirect_uri`),
/// on the authority of the Profile's own session here. The engine issues
/// to a foreign recipient without it too; then the token carries the
/// Binding and no proof, and the installation's administrative account is
/// not issued there at all.
#[async_trait::async_trait]
pub trait OwnPresentations: Send + Sync {
    async fn present(&self, sign_in: PresentedSignIn<'_>) -> Result<Vec<u8>, PresentationRefused>;

    /// How `held`, the recipient's approved disclosure of `profile` as
    /// committed, answers `requested`, its site's signed request: judged on
    /// the sealed revision alone, by each claim's type, verification,
    /// sharing mode, refusal and recorded absence, whichever client or route
    /// asked for the approval. Neither the Profile now nor a client's own
    /// consent is read.
    async fn held_answer(
        &self,
        profile: ProfileId,
        recipient: OrgId,
        held: &sid_core::models::binding_disclosure::ApprovedBindingDisclosure,
        requested: &[sid_core::models::ClaimRequest],
    ) -> Result<SiteDisclosure, PresentationRefused>;

    /// Whether the answer the holder approved for `query`'s request is
    /// exactly the one the site holds under its condition, decided from the
    /// approved snapshot's commitments and signed evidence for the Profile's
    /// existing Binding to the recipient, before any value is opened. When
    /// it is, the entry is presented by reference and the holder's client
    /// prepares no field; otherwise the answer is presented whole.
    async fn answers_held(&self, query: HeldAnswerQuery<'_>) -> Result<bool, PresentationRefused>;

    /// Whether the copy `query` names is the answer the holder approved and,
    /// when it is, which of the facts it discloses still stand now
    /// ([`sid_fed::claim_freshness::assess`]). Nothing is said of a field
    /// that copy does not disclose, and nothing is signed, stored or marked.
    async fn freshness_of(
        &self,
        query: claim_freshness::FreshnessQuery<'_>,
    ) -> Result<sid_fed::claim_freshness::CopyFreshness, PresentationRefused>;

    /// The current version of `profile`'s fields a review of a disclosure to
    /// `recipient` is read over, from the owner of its evidence, with the
    /// claims `held`, the recipient's approved disclosure as committed (none
    /// before any), decides.
    async fn review(
        &self,
        profile: ProfileId,
        recipient: OrgId,
        held: Option<&sid_core::models::binding_disclosure::ApprovedBindingDisclosure>,
    ) -> Result<ReviewedSource, PresentationRefused>;

    /// Seal `approval` for its recipient: the material of exactly the
    /// reviewed version the approved claims need, opaque to this
    /// installation, which keeps it with the decision.
    async fn seal(&self, approval: ApprovalToSeal<'_>) -> Result<Vec<u8>, SealRefused>;

    /// The openings of those of `names` that `held`, the recipient's
    /// approved disclosure of `profile` as committed, shares, for the
    /// holder's client to check and present. A name it does not share (a
    /// later whole replacement through another application refused or
    /// omitted it) is left out: the latest decision stands.
    async fn held_presentation(
        &self,
        profile: ProfileId,
        recipient: OrgId,
        held: &sid_core::models::binding_disclosure::ApprovedBindingDisclosure,
        names: &[String],
    ) -> Result<HeldPresentation, PresentationRefused>;
}

/// The authorization outcome of the evidence owner's refusal: the entry is
/// denied, or retried once the owner can answer.
pub(crate) fn presentation_refused(
    refused: PresentationRefused,
) -> authorization::AuthorizationError {
    match refused {
        PresentationRefused::Denied(reason) => {
            tracing::info!(%reason, "no presentation for this sign-in");
            sid_authn::oauth2::AuthorizeError::AccessDenied.into()
        }
        PresentationRefused::Unavailable(cause) => {
            OAuthError::unavailable("presentation", cause).into()
        }
    }
}

/// Whether the federation site `client` was registered from still stands
/// now, checked with `identities`: its statement verifies again under the
/// installation's status policy, so a site whose certificate is known
/// revoked, or whose statement's time has passed, is no usable client. Any
/// other client is not concerned. Status the policy requires and cannot
/// get now is unavailability, retried, never a pass.
pub(crate) async fn site_admission_stands(
    storage: &dyn StorageBackend,
    identities: Option<&dyn sid_fed::recipient::PresentedIdentities>,
    client: &OAuth2Client,
) -> Result<(), OAuthError> {
    let Some(statement) = &client.participant_admission else {
        return Ok(());
    };
    let Some(identities) = identities else {
        warn!(client_id = %client.client_id, "a federation site's client without a verifier");
        return Err(OAuthError::ClientRefused);
    };
    let policy = crate::login_settings::in_force(storage)
        .await
        .map_err(|e| internal("login settings", e))?
        .status_policy;
    match identities
        .accept_admission(statement, &policy, std::time::SystemTime::now())
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.undecided() => Err(OAuthError::unavailable("site certificate status", e)),
        Err(e) => {
            warn!(client_id = %client.client_id, error = %e, "a federation site's admission no longer stands");
            Err(OAuthError::ClientRefused)
        }
    }
}

/// What the OAuth endpoints of one installation are built from.
pub struct OAuthParts {
    pub storage: Arc<dyn StorageBackend>,
    pub oauth2: Arc<OAuth2Server>,
    /// The installation's own bearer-token signer; none in a host that
    /// issues no bearer tokens, which then offers no token exchange.
    pub jwt: Option<Arc<JwtService>>,
    pub issuers: Arc<IssuerRegistry>,
    /// The installation's organization: machine users and provisioning
    /// connectors belong to it, and only its issuer serves them.
    pub installation_org: OrgId,
    /// Decides who may inspect a resource's tokens and what a connector is
    /// granted.
    pub authz: Arc<sid_authz::CeAuthzEngine<dyn StorageBackend>>,
    pub revocation: Arc<RevocationCache>,
    /// Ends a session everywhere when one of its credentials is replayed.
    pub cascade: Arc<RevocationCascadeService>,
    /// The cache every replica shares: machine user rate limits count there.
    pub cache: Arc<dyn CacheBackend>,
    /// Where the login requirements come from.
    pub login_policy: Arc<dyn LoginPolicySource>,
    /// The installation URL (`https://sid.example.com`): the device
    /// verification page is under it.
    pub installation_url: String,
    /// Opens the address an invite was sent to.
    pub keys: Arc<dyn sid_keys::KeyManager>,
}

/// The OAuth endpoints of one installation.
pub struct OAuth {
    storage: Arc<dyn StorageBackend>,
    keys: Arc<dyn sid_keys::KeyManager>,
    oauth2: Arc<OAuth2Server>,
    jwt: Option<Arc<JwtService>>,
    issuers: Arc<IssuerRegistry>,
    installation_org: OrgId,
    authz: Arc<sid_authz::CeAuthzEngine<dyn StorageBackend>>,
    revocation: Arc<RevocationCache>,
    cascade: Arc<RevocationCascadeService>,
    /// DPoP proofs seen, shared by every replica (RFC 9449 §11.1).
    dpop: DPopValidator,
    /// Client assertion `jti`s seen, shared by every replica (RFC 7523 §3).
    assertion_jti_log: sid_authn::client_assertion::AssertionJtiLog,
    rate_limiter: RateLimiter,
    rate_limit_stats: Arc<RateLimitStats>,
    login_policy: Arc<dyn LoginPolicySource>,
    installation_url: String,
    /// Makes the proof of an own Profile for a sign-in at another
    /// organization; none in an installation that issues no such proof.
    presentations: Option<Arc<dyn OwnPresentations>>,
    /// Verifies the admission a federation site's client was registered on
    /// again at each use; none in an installation that verifies no
    /// federation evidence, which then serves no such client.
    site_evidence: Option<Arc<dyn sid_fed::recipient::PresentedIdentities>>,
    /// Confirms the invitations other installations sent to the accounts
    /// here; none in an installation that takes no notices of them.
    delivered: Option<crate::federation_site::DeliveredInvitations>,
}

impl OAuth {
    pub fn new(parts: OAuthParts) -> Self {
        let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = parts.storage.clone();
        Self {
            dpop: DPopValidator::new(ceremonies.clone()),
            assertion_jti_log: sid_authn::client_assertion::AssertionJtiLog::new(ceremonies),
            rate_limiter: RateLimiter::new(parts.cache.clone()),
            rate_limit_stats: Arc::new(RateLimitStats::new(parts.cache)),
            storage: parts.storage,
            keys: parts.keys,
            oauth2: parts.oauth2,
            jwt: parts.jwt,
            issuers: parts.issuers,
            installation_org: parts.installation_org,
            authz: parts.authz,
            revocation: parts.revocation,
            cascade: parts.cascade,
            login_policy: parts.login_policy,
            installation_url: parts.installation_url,
            presentations: None,
            site_evidence: None,
            delivered: None,
        }
    }

    /// Confirm the invitations `delivered` here to the sites that name them
    /// in their requests from now on.
    pub fn set_delivered_invitations(
        &mut self,
        delivered: crate::federation_site::DeliveredInvitations,
    ) {
        self.delivered = Some(delivered);
    }

    /// The confirmation that the invitation the signed request of `client`'s
    /// site named was delivered to `profile_id`, for the Binding `issuer`
    /// gives that recipient; none when it was not. One that cannot be made
    /// now is none too: the sign-in itself asks nothing of it, and the
    /// recipient admits by the invitation only with it.
    pub(crate) async fn invitation_confirmation(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile_id: ProfileId,
        requested: &sid_core::models::RequestedInvitation,
    ) -> Option<sid_core::models::InvitationConfirmation> {
        let delivered = self.delivered.as_ref()?;
        let admission = authorization::site_admission(client)?;
        let made = async {
            let profile = self
                .storage
                .get_profile(profile_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or("the account is gone")?;
            let subject = self
                .subject_for(issuer, &profile, client)
                .await
                .map_err(|e| e.to_string())?;
            let binding =
                sid_core::models::BindingId::parse(&subject).map_err(|e| e.to_string())?;
            delivered
                .confirmation(
                    (admission.recipient_org, admission.site),
                    requested,
                    profile_id,
                    binding.into_uuid(),
                )
                .await
                .map_err(|e| e.to_string())
        };
        made.await.unwrap_or_else(|e: String| {
            warn!(client_id = %client.client_id, error = %e, "an invitation is not confirmed");
            None
        })
    }

    /// Verify the admissions federation sites' clients were registered on
    /// with `identities` from now on.
    pub fn set_site_evidence(
        &mut self,
        identities: Arc<dyn sid_fed::recipient::PresentedIdentities>,
    ) {
        self.site_evidence = Some(identities);
    }

    async fn check_site_evidence(&self, client: &OAuth2Client) -> Result<(), OAuthError> {
        site_admission_stands(self.storage.as_ref(), self.site_evidence.as_deref(), client).await
    }

    /// Make the proofs of own Profiles for sign-ins at other organizations
    /// with `presentations` from now on.
    pub fn set_own_presentations(&mut self, presentations: Arc<dyn OwnPresentations>) {
        self.presentations = Some(presentations);
    }

    /// The proof for the sign-in `request` asks of `profile_id` at the
    /// foreign recipient `issuer` serves, when this installation makes one:
    /// only for a recipient that is not the installation's own organization,
    /// only with a nonce to answer. The request's own values bind it, never
    /// a second copy of them.
    pub(crate) async fn presentation_for(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        profile_id: ProfileId,
        request: &sid_authn::oauth2::ValidatedAuthorizeRequest,
        (disclosure, openings, attested): (
            Option<&SiteDisclosure>,
            &[sid_core::models::binding_disclosure::FieldOpening],
            &[sid_core::models::binding_disclosure::FieldInclusion],
        ),
        offered: Option<&sid_fed::held_disclosure::HeldOffer>,
    ) -> Result<Option<Vec<u8>>, authorization::AuthorizationError> {
        use authorization::AuthorizationError;
        if issuer.recipient_org == self.installation_org {
            return Ok(None);
        }
        let (Some(presentations), Some(challenge)) = (
            &self.presentations,
            request.nonce.as_deref().filter(|n| !n.is_empty()),
        ) else {
            return Ok(None);
        };
        // The proof names the subject the token will carry.
        let profile = self
            .storage
            .get_profile(profile_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "the presented account is not read");
                AuthorizationError::Internal
            })?
            .ok_or_else(|| {
                tracing::error!("the presented account is gone");
                AuthorizationError::Internal
            })?;
        let subject = self.subject_for(issuer, &profile, client).await?;
        let binding = sid_core::models::BindingId::parse(&subject).map_err(|e| {
            tracing::error!(error = %e, "a foreign recipient's subject is no Binding");
            AuthorizationError::Internal
        })?;
        presentations
            .present(PresentedSignIn {
                profile: profile_id,
                recipient: issuer.recipient_org,
                binding,
                openings,
                attested,
                challenge,
                verifier_context: &request.redirect_uri,
                disclosure,
                offered,
            })
            .await
            .map(Some)
            .map_err(presentation_refused)
    }

    /// The owner of `issuer`'s own Profiles' evidence when `issuer` serves a
    /// foreign recipient: a disclosure to it is reviewed and sealed there.
    pub(crate) fn evidence_owner(&self, issuer: &OidcIssuer) -> Option<&dyn OwnPresentations> {
        if issuer.recipient_org == self.installation_org {
            return None;
        }
        self.presentations.as_deref()
    }

    /// The disclosure `profile` holds for the organization of `client`, as
    /// committed: its approval in force, or the revision of an ended one;
    /// none before any approval.
    pub(crate) async fn disclosure_held_for(
        &self,
        profile: ProfileId,
        client: &OAuth2Client,
    ) -> Result<Option<sid_core::models::binding_disclosure::BindingDisclosure>, SidError> {
        let recipient = sid_authn::subject::binding_scope(client)?;
        self.storage.binding_disclosure(profile, &recipient).await
    }

    /// How `profile`'s approval in force for the organization of `client`
    /// answers `requested`, from the owner of its evidence; none without
    /// such an owner or an approval in force.
    pub(crate) async fn approved_answer(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        requested: &[sid_core::models::ClaimRequest],
    ) -> Result<Option<ApprovedAnswer>, PresentationRefused> {
        let Some(owner) = self.evidence_owner(issuer) else {
            return Ok(None);
        };
        let held = self
            .disclosure_held_for(profile, client)
            .await
            .map_err(|e| PresentationRefused::Unavailable(e.to_string()))?
            .and_then(|held| held.into_approved());
        let Some(held) = held else {
            return Ok(None);
        };
        let disclosure = owner
            .held_answer(profile, issuer.recipient_org, &held, requested)
            .await?;
        Ok(Some(ApprovedAnswer { held, disclosure }))
    }

    /// Whether `disclosure`, the approved answer to `requested`, leaves
    /// something for the holder to decide: a required claim it does not
    /// answer, or another one `profile` has a value for now. A claim without
    /// a value offers no choice, and its absence is no refusal
    /// (authz/consent-flow.md, OIDC scope requests). The Profile is read
    /// only where that changes the answer.
    pub(crate) async fn disclosure_owed(
        &self,
        profile: ProfileId,
        requested: &[sid_core::models::ClaimRequest],
        disclosure: &SiteDisclosure,
    ) -> Result<bool, SidError> {
        let undecided: Vec<_> = requested
            .iter()
            .filter(|r| disclosure.undecided.contains(&r.claim_name))
            .collect();
        if undecided.is_empty() {
            return Ok(false);
        }
        if undecided
            .iter()
            .any(|r| r.level == sid_core::models::ClaimLevel::Required)
        {
            return Ok(true);
        }
        let values = self.current_values(profile).await?;
        Ok(undecided
            .iter()
            .any(|r| sid_core::models::consent::disclosed_for(r, &values).is_some()))
    }

    /// Refuse `profile_id` at the foreign recipient `issuer` serves when it
    /// is held back from other organizations ([`Self::held_back_abroad`]).
    /// Its own applications are not concerned.
    pub(crate) async fn refuse_if_held_back(
        &self,
        issuer: &OidcIssuer,
        profile_id: ProfileId,
    ) -> Result<(), authorization::AuthorizationError> {
        if self
            .held_back_abroad(issuer.recipient_org, profile_id)
            .await?
        {
            return Err(sid_authn::oauth2::AuthorizeError::AccessDenied.into());
        }
        Ok(())
    }

    /// Whether `profile_id` is held back from the organization `recipient`:
    /// every grant that names a user to an application asks this before a
    /// Binding or a token exists (the authorization request, the device
    /// approval and its grant), so they refuse alike. Two accounts are:
    ///
    /// - an identity admitted through federation, whose admitting
    ///   installation gives it no second Binding to another organization;
    /// - the installation's administrative account when this installation
    ///   makes no presentation of its own Profiles. An installation without
    ///   that capability is no source of a Work credential for another
    ///   organization, not even as a bare subject; one composed with it
    ///   decides each sign-in there ([`OwnPresentations`]).
    pub(crate) async fn held_back_abroad(
        &self,
        recipient: OrgId,
        profile_id: ProfileId,
    ) -> sid_core::Result<bool> {
        if recipient == self.installation_org {
            return Ok(false);
        }
        let received = self
            .storage
            .get_profile(profile_id)
            .await?
            .is_some_and(|p| p.profile_type == ProfileType::Federated);
        if received {
            tracing::info!(
                %recipient,
                "a received identity is not presented to another organization"
            );
            return Ok(true);
        }
        if self.presentations.is_some() {
            return Ok(false);
        }
        let administrative = self.storage.administrative_work().await?;
        let abroad = administrative.is_some_and(|work| work.profile == profile_id);
        if abroad {
            tracing::info!(
                %recipient,
                "the administrative account is not presented to another organization"
            );
        }
        Ok(abroad)
    }

    /// Read the login requirements from `source` from now on.
    pub fn set_login_policy(&mut self, source: Arc<dyn LoginPolicySource>) {
        self.login_policy = source;
    }

    /// Where the login requirements are read from.
    pub fn login_policy(&self) -> &dyn LoginPolicySource {
        self.login_policy.as_ref()
    }

    /// The DPoP validator, whose replay record every endpoint shares.
    pub fn dpop(&self) -> &DPopValidator {
        &self.dpop
    }

    /// The login requirements of an authentication for `client_id` (none:
    /// the organization's). A source that cannot state them refuses rather
    /// than leaving a baseline in their place.
    pub async fn login_requirements(
        &self,
        client_id: Option<&str>,
    ) -> Result<LoginRequirements, OAuthError> {
        self.login_policy
            .requirements(client_id)
            .await
            .map_err(|e| OAuthError::unavailable("login policy", e))
    }

    /// The `sub` a token `issuer` gives `client` carries for `profile`, under
    /// the rule of that hop.
    pub async fn subject_for(
        &self,
        issuer: &OidcIssuer,
        profile: &Profile,
        client: &OAuth2Client,
    ) -> Result<String, OAuthError> {
        let rule = SubjectRule::for_hop(issuer, client, self.installation_org).map_err(|e| {
            tracing::error!(error = %e, client = %client.client_id, "no subject rule for this hop");
            OAuthError::Internal
        })?;
        resolve_subject(self.storage.as_ref(), profile, client, rule)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, client = %client.client_id, "subject not resolved");
                OAuthError::Internal
            })
    }

    /// The `sub` a session's tokens were issued, while it still stands: the
    /// subject the hop's rule gives `profile` at `client` today, looked up
    /// without allocating, is the one recorded. A binding removed since, or
    /// a registration under which the rule gives another subject, ends the
    /// old grant (RFC 6749 §5.2 `invalid_grant`): it is never given a new
    /// binding or a token for another subject.
    pub async fn standing_subject(
        &self,
        issuer: &OidcIssuer,
        profile: &Profile,
        client: &OAuth2Client,
        issued: &sid_core::models::IssuedSubject,
    ) -> Result<String, OAuthError> {
        let rule = SubjectRule::for_hop(issuer, client, self.installation_org).map_err(|e| {
            tracing::error!(error = %e, client = %client.client_id, "no subject rule for this hop");
            OAuthError::Internal
        })?;
        let stands = subject_stands(self.storage.as_ref(), profile, client, rule, issued.sub)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, client = %client.client_id, "subject not read");
                OAuthError::Internal
            })?;
        if stands {
            Ok(issued.sub.to_string())
        } else {
            Err(OAuthError::token(
                TokenError::InvalidGrant,
                "the grant's subject no longer stands",
            ))
        }
    }

    /// A Profile's primary email and phone for token claims; a failed read
    /// fails the request rather than issue tokens without them.
    pub async fn primary_contacts(
        &self,
        profile_id: ProfileId,
    ) -> Result<(Option<ProfileEmail>, Option<ProfilePhone>), OAuthError> {
        let email = self
            .storage
            .get_primary_profile_email(profile_id)
            .await
            .map_err(|e| internal("token claims", e))?;
        let phone = self
            .storage
            .get_primary_profile_phone(profile_id)
            .await
            .map_err(|e| internal("token claims", e))?;
        Ok((email, phone))
    }

    /// The DPoP proof of a token request, the value of its single `DPoP`
    /// header, validated under `policy` against `target`, the request as it
    /// was received (RFC 9449 §4.3, §5). `None` is a request without a proof
    /// the policy admits; a proof the policy requires and the request lacks,
    /// or one sent while DPoP is turned off, refuses the request.
    pub async fn validate_dpop_proof(
        &self,
        policy: &DpopPolicy,
        proof: Option<&str>,
        target: &RequestTarget,
    ) -> Result<Option<DPopBinding>, OAuthError> {
        self.dpop
            .validate_for_client(policy, proof, &target.method, &target.uri)
            .await
            .map_err(|e| match e {
                // An unreachable replay record cannot rule out a replay; the
                // client retries the same request.
                sid_authn::dpop::DPopError::ReplayStoreUnavailable => {
                    OAuthError::unavailable("DPoP replay record", "replay store unreachable")
                }
                other => {
                    warn!("DPoP proof validation failed: {}", other);
                    OAuthError::Dpop(other.to_string())
                }
            })
    }

    /// The issuer whose protocol endpoints a request reached by the route's
    /// handle ([`IssuerRegistry::routed`]).
    pub async fn routed_issuer(&self, handle: &str) -> sid_core::Result<Option<OidcIssuer>> {
        self.issuers.routed(handle).await
    }

    /// The issuer a request's path names, when it serves clients of
    /// `client_org`. An unknown handle and a client of another issuer both
    /// yield `None`: to the caller the client is unknown at this endpoint,
    /// and no other issuer stands in.
    pub async fn issuer_serving(
        &self,
        handle: &str,
        client_org: Option<OrgId>,
    ) -> Result<Option<OidcIssuer>, OAuthError> {
        let issuer = self.issuers.by_handle(handle).await.map_err(|e| {
            warn!(error = %e, "reading the request's OIDC issuer");
            OAuthError::Internal
        })?;
        Ok(issuer.filter(|issuer| issuer.serves(client_org)))
    }

    /// The client a request to the endpoint of issuer `issuer_handle`
    /// authenticates as (RFC 6749 §2.3), with that issuer, as every issuer
    /// establishes it; a federation site's client also while its admission
    /// still stands, which only this installation verifies.
    pub async fn authenticated_client(
        &self,
        issuer_handle: &str,
        auth: &ClientAuthentication,
    ) -> Result<(OAuth2Client, OidcIssuer), OAuthError> {
        sid_authn::client_auth::authenticated_client(
            self.storage.as_ref(),
            &self.issuers,
            (issuer_handle, auth),
            (&self.oauth2, &self.assertion_jti_log),
            self,
        )
        .await?
        .map_err(client_refusal)
    }

    /// The issuer `issuer_handle` names, when it serves the active `client`
    /// and, for another organization's federation site, its admission still
    /// stands. A client this issuer does not serve is refused exactly like
    /// one that does not exist (`invalid_client`). The authorization and the
    /// token endpoints both establish their client through it.
    pub async fn client_issuer(
        &self,
        issuer_handle: &str,
        client: &OAuth2Client,
    ) -> Result<OidcIssuer, OAuthError> {
        let issuer = self
            .issuer_serving(issuer_handle, client.org_id)
            .await?
            .ok_or(OAuthError::ClientRefused)?;
        if !client.active {
            return Err(OAuthError::ClientRefused);
        }
        self.check_site_evidence(client).await?;
        Ok(issuer)
    }

    /// Check the credential a request to `issuer` presents for `client`. A
    /// public client presents none; a confidential one proves itself by the
    /// method it registered (OIDC Dynamic Client Registration 1.0 §2
    /// `token_endpoint_auth_method`), so a secret registered for Basic is
    /// not accepted from the request body, and a `private_key_jwt` client
    /// signs an assertion for this issuer's token endpoint with a registered
    /// key (RFC 7523 §3).
    async fn check_client_authentication(
        &self,
        client: &OAuth2Client,
        issuer: &OidcIssuer,
        auth: &ClientAuthentication,
    ) -> Result<(), OAuthError> {
        auth.verify(
            client,
            &issuer.canonical_url,
            &self.oauth2,
            &self.assertion_jti_log,
        )
        .await
        .map_err(client_refusal)
    }

    /// The machine user a token request authenticates as, the `kid` of the
    /// credential it used and the issuer its request reached: machine users
    /// belong to the installation, so only the installation organization's
    /// issuer serves them; any other endpoint knows no such client.
    async fn authenticate_machine_user(
        &self,
        issuer_handle: &str,
        auth: &ClientAuthentication,
    ) -> Result<(MachineUser, String, OidcIssuer), OAuthError> {
        use sid_core::models::{CredentialStatus, MachineCredentialType};

        let issuer = self
            .issuer_serving(issuer_handle, Some(self.installation_org))
            .await?
            .ok_or(OAuthError::ClientRefused)?;
        let mu = self
            .storage
            .get_machine_user_by_client_id(auth.client_id())
            .await?
            .ok_or(OAuthError::ClientRefused)?;
        if !mu.can_authenticate() {
            warn!(client_id = %mu.client_id, "inactive machine user tried to authenticate");
            return Err(OAuthError::ClientRefused);
        }
        let credentials = self.storage.list_machine_credentials_by_user(mu.id).await?;
        let usable = |c: &&sid_core::models::MachineUserCredential, kind: MachineCredentialType| {
            c.credential_type == kind
                && matches!(
                    c.status,
                    CredentialStatus::Active | CredentialStatus::GracePeriod
                )
                && !c.is_expired()
        };
        let used = match auth {
            ClientAuthentication::Basic { secret, .. }
            | ClientAuthentication::Post { secret, .. } => credentials
                .iter()
                .filter(|c| usable(c, MachineCredentialType::ClientSecret))
                .find(|c| {
                    sid_authn::bearer_secret::matches(secret.expose_secret(), &c.credential_data)
                })
                .map(|c| c.kid.clone()),
            ClientAuthentication::Assertion { assertion, .. } => {
                // The assertion's audience is the token endpoint of the issuer
                // the request reached, so one made for another issuer is
                // refused (RFC 7523 §3).
                let audience = token_endpoint(&issuer);
                let mut valid = None;
                for cred in credentials
                    .iter()
                    .filter(|c| usable(c, MachineCredentialType::PrivateKeyJwt))
                {
                    let Some(alg) = cred.algorithm.as_deref() else {
                        continue;
                    };
                    match sid_authn::client_assertion::validate_client_assertion(
                        assertion,
                        &mu.client_id,
                        &audience,
                        &cred.credential_data,
                        alg,
                        &self.assertion_jti_log,
                    )
                    .await
                    {
                        Ok(_) => {
                            valid = Some(cred.kid.clone());
                            break;
                        }
                        Err(e) => {
                            warn!(client_id = %mu.client_id, error = %e, "client assertion refused");
                        }
                    }
                }
                valid
            }
            ClientAuthentication::None { .. } => None,
        };
        let Some(kid) = used else {
            return Err(OAuthError::ClientRefused);
        };
        Ok((mu, kid, issuer))
    }

    /// The resource a new grant of `requester` under `issuer` is for: the
    /// one the request's `resource` values name, or the requester's default
    /// (RFC 8707 §2).
    pub async fn select_target<'r>(
        &self,
        issuer: &OidcIssuer,
        requester: impl Into<Requester<'r>>,
        resource: &[String],
    ) -> Result<Target, OAuthError> {
        let requested =
            sid_authn::target::requested_indicator(resource).map_err(OAuthError::Target)?;
        sid_authn::target::select_target(
            self.storage.as_ref(),
            issuer.id,
            requester,
            requested.as_ref(),
        )
        .await?
        .map_err(OAuthError::Target)
    }

    /// The resource an existing grant bound to `bound` is redeemed for: the
    /// request may only repeat it, and it must still accept tokens for
    /// `client` (RFC 8707 §2.2).
    pub async fn resume_target<'r>(
        &self,
        issuer: &OidcIssuer,
        client: impl Into<Requester<'r>>,
        bound: ResourceId,
        resource: &[String],
    ) -> Result<Target, OAuthError> {
        let requested =
            sid_authn::target::requested_indicator(resource).map_err(OAuthError::Target)?;
        sid_authn::target::resume_target(
            self.storage.as_ref(),
            issuer.id,
            client,
            bound,
            requested.as_ref(),
        )
        .await?
        .map_err(OAuthError::Target)
    }

    /// The signer of `issuer`; a key that cannot be opened fails the request.
    pub async fn issuer_signer(
        &self,
        issuer: &OidcIssuer,
    ) -> Result<Arc<IssuerSigner>, OAuthError> {
        self.issuers.signer(issuer).await.map_err(|e| {
            warn!(error = %e, issuer = %issuer.canonical_url, "issuer signing key unavailable");
            OAuthError::Internal
        })
    }

    /// End a session whose credential was replayed (a reused authorization
    /// code, device code or refresh token): its access tokens, refresh
    /// tokens and the session itself. `action` names the replay in the audit
    /// trail.
    pub async fn revoke_compromised_session(
        &self,
        session_id: Option<SessionId>,
        action: &str,
    ) -> Result<(), OAuthError> {
        let Some(session_id) = session_id else {
            return Ok(());
        };
        warn!(%session_id, action, "credential replayed; revoking its session");
        self.end_replayed_session(session_id, action).await
    }

    async fn end_replayed_session(
        &self,
        session_id: SessionId,
        action: &str,
    ) -> Result<(), OAuthError> {
        self.cascade
            .revoke_session(
                session_id,
                RevocationReason::AnomalyDetected,
                "system",
                action,
                sid_core::models::MutationPurpose::IssuedCredential,
            )
            .await
            .map(drop)
            .map_err(|e| internal("revoke a compromised session", e))
    }

    /// End the application grant whose refresh token its client revoked
    /// (RFC 7009 §2.1): the grant's session with its access and refresh
    /// tokens, and what that session owes its relying party. The sign-in
    /// session it was created from and other grants are left as they are. A
    /// grant already ended (a repeated revocation) ends nothing further.
    async fn end_revoked_grant(
        &self,
        session_id: SessionId,
        client_id: &str,
    ) -> Result<(), OAuthError> {
        self.cascade
            .revoke_session(
                session_id,
                // Asked for by the grant's own client, not a sign of replay.
                RevocationReason::UserRequested,
                client_id,
                "token.revoke",
                sid_core::models::MutationPurpose::IssuedCredential,
            )
            .await
            .map(drop)
            .map_err(|e| internal("end a revoked grant", e))
    }

    /// Enforce a machine user's restrictions (IP allowlist and rate limit)
    /// after it authenticated, before anything is issued.
    async fn enforce_machine_restrictions(
        &self,
        mu: &MachineUser,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<(), OAuthError> {
        // A request from elsewhere is a client this endpoint does not
        // authorize (RFC 6749 §5.2 `unauthorized_client`).
        let not_allowed = || {
            OAuthError::token(
                TokenError::UnauthorizedClient,
                "the client may not request tokens from this address",
            )
        };
        if !mu.restrictions.ip_allowlist.is_empty() {
            let addr = client_ip.ok_or_else(not_allowed)?;
            if !mu
                .restrictions
                .ip_allowlist
                .iter()
                .any(|entry| ip_matches(entry, &addr))
            {
                warn!(
                    "Machine user {} request from {} denied by IP allowlist",
                    mu.client_id, addr
                );
                return Err(not_allowed());
            }
        }
        if mu.restrictions.rate_limit_rpm > 0
            && !self
                .rate_limiter
                .check_and_record(&mu.client_id, mu.restrictions.rate_limit_rpm)
                .await
                .map_err(|e| OAuthError::unavailable("machine user rate limit", e))?
        {
            warn!(
                "Machine user {} rate limited ({}rpm)",
                mu.client_id, mu.restrictions.rate_limit_rpm
            );
            let stats = self.rate_limit_stats.clone();
            tokio::spawn(async move {
                stats.record_block(None, "machine_user_token").await;
            });
            return Err(OAuthError::RateLimited {
                rpm: mu.restrictions.rate_limit_rpm,
            });
        }
        Ok(())
    }
}

/// The token endpoint of `issuer`, as its discovery document advertises it:
/// the `htu` of a DPoP proof sent there (RFC 9449 §4.3) and the audience of a
/// client assertion (RFC 7523 §3).
fn token_endpoint(issuer: &OidcIssuer) -> String {
    sid_authn::issuer::token_endpoint(&issuer.canonical_url)
}

/// Whether `addr` is the IP or within the CIDR block `entry` names (IPv4 or
/// IPv6); a malformed entry or a mixed family matches nothing.
fn ip_matches(entry: &str, addr: &std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    let Some((network, prefix)) = entry.split_once('/') else {
        return entry.parse::<IpAddr>() == Ok(*addr);
    };
    let (Ok(network), Ok(prefix)) = (network.parse::<IpAddr>(), prefix.parse::<u32>()) else {
        return false;
    };
    match (network, addr) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            if prefix > 32 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(*ip) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            if prefix > 128 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(*ip) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
