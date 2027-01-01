// SPDX-License-Identifier: AGPL-3.0-only
//! Signing a user in once a ceremony verified them: the rules a verified
//! sign-in passes (anomaly detection over the account's sign-in history and
//! the client address, the login requirements, the attempt counters behind
//! the lockout), and storing its session under the installation's
//! concurrent-session limit with its credential delivered as the ceremony's
//! client takes it. Every ceremony that signs a user in (password, passkey,
//! upstream provider) completes through this one path.

use std::net::IpAddr;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use sid_authn::anomaly::AnomalyDetector;
use sid_authn::browser_session::{BrowserCookie, BrowserCsrf};
use sid_authn::captcha::{CaptchaGate, CaptchaProvider};
use sid_authn::challenge_store::{ChallengeStore, ChallengeStoreError};
use sid_authn::geoip::GeoIpChain;
use sid_authn::ip_intelligence::IpIntelligenceAggregator;
use sid_authn::jwt::JwtService;
use sid_authn::login_policy::LoginRequirements;
use sid_authn::native_session::{self, NativeError, NativePolicy};
use sid_authn::opaque::OpaqueRouter;
use sid_authn::password_sign_in::{
    OpenedPassword, PasswordSignInError, PasswordSignInHost, PendingSignIn, Started, Verified,
};
use sid_authn::revocation_cache::RevocationCache;
use sid_authn::second_factor::pending::{
    CommitError, CompletedContext, Completion, FirstFactorFence, FirstFactorProofs, PendingError,
    PendingSignInHost,
};
use sid_authn::second_factor::{FactorError, FactorSpend};
use sid_authn::sign_in_delivery::{BrowserCredential, CeremonyClient, Delivery, SignedIn};
use sid_authn::sign_in_security::{
    Admission, AdmittedKind, AdmittedSession, AttemptAuthentication, Evaluated, FirstFactor,
    FirstFactorRefusal, Judged, SignInAttempt, SignInRefusal, SignInSecurityHost, device_id,
    implied_auth_level,
};
use sid_core::Error as SidError;
use sid_core::models::event::{Event, event_types};
use sid_core::models::security_policy::{EnforcementMode, SecurityPolicy};
use sid_core::models::session::AuthLevel;
use sid_core::models::{
    ActorFence, AuditEntry, Credential, CredentialData, CredentialFence, MutationContext,
    OperationCompletion, OperationKey, PrincipalAssignmentFence, Profile, ProfileId, Session,
    SessionEnd, SessionId, SignInProof, UpstreamLinkFence,
};
use sid_ids::OpaqueLoginId;
use sid_plugin::CredentialStore;
use sid_plugin::SignInHistoryStore;
use sid_plugin::crypto::StoredCredential;
use sid_plugin::storage::StorageBackend;
use sid_proto::sid::v1::authn::NativeCredentialSet;
use tracing::{info, warn};

/// The passkey among the local sign-in methods.
pub(crate) const PASSKEY_METHOD: &str = "webauthn";

/// The local sign-in methods an installation serves, by the names the
/// sign-in API uses: the password always, and a passkey through the
/// discoverable flow where the installation has a relying party (`passkeys`).
/// One list for what a page shows before an identifier is typed and for what
/// is offered after it.
pub(crate) fn local_sign_in_methods(passkeys: bool) -> Vec<String> {
    let mut methods = vec!["opaque".to_owned()];
    if passkeys {
        methods.push(PASSKEY_METHOD.to_owned());
    }
    methods
}

/// Why a sign-in is refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    /// The sign-in rules refused it, or ask for something first.
    #[error("sign-in refused: {0:?}")]
    Rules(SignInRefusal),
    /// The credential, upstream link or assignment it proved, or the login
    /// policy it was admitted under, changed before the session committed, or the pending context it
    /// completes ended: it completes nothing and is started again.
    #[error("the sign-in's proof or policy changed")]
    Fenced,
    /// The login settings an outside identity was admitted under changed
    /// before its session committed: nothing committed, and the admission
    /// is decided again under the settings in force.
    #[error("the login settings changed since the identity was admitted")]
    AdmissionChanged,
    /// The keyed operation it completes already committed its session.
    #[error("the sign-in already completed")]
    AlreadyCompleted,
    /// The native session's refresh generation could not be issued.
    #[error(transparent)]
    Native(#[from] NativeError),
    /// A dependency the sign-in needs cannot answer now; the client retries.
    #[error("{what} unavailable: {cause}")]
    Unavailable { what: &'static str, cause: String },
    /// The password sign-in refused or failed.
    #[error(transparent)]
    Password(#[from] PasswordSignInError),
    /// The identifier is not a valid principal.
    #[error("invalid identifier: {0}")]
    InvalidIdentifier(String),
    /// The pending second-factor context the call continues has ended.
    #[error("the sign-in has ended")]
    SessionEnded,
    /// The sign-in's kept state is gone; it is started again.
    #[error("the sign-in expired")]
    Expired,
    /// The account no longer signs in; one answer whatever the reason.
    #[error("authentication failed")]
    AuthenticationFailed,
    /// The host serves browsers alone: it was given no token signer, so a
    /// native client's bearer delivery and a bearer token's step-up are not
    /// part of it. Refused before anything commits.
    #[error("bearer tokens are not served by this host")]
    BearerNotServed,
    /// The installation has no WebAuthn relying party, and the call is a
    /// passkey ceremony or the sign-in needs one: no other method the account
    /// has meets its requirements. Refused before anything commits.
    #[error("passkeys are not configured on this installation")]
    PasskeysNotConfigured,
    /// The sign-in's kept state could not be read or written.
    #[error(transparent)]
    Ceremony(#[from] ChallengeStoreError),
    /// The store failed.
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// A failure of this installation; its cause is in the log, not the
    /// refusal.
    #[error("internal error")]
    Internal,
}

impl From<SignInRefusal> for SignInError {
    fn from(r: SignInRefusal) -> Self {
        Self::Rules(r)
    }
}

fn internal(operation: &'static str, cause: impl std::fmt::Display) -> SignInError {
    tracing::error!(operation, error = %cause, "internal failure");
    SignInError::Internal
}

/// A failed read of the factors a sign-in offers: only the store answers
/// there.
fn factor_failure(e: FactorError) -> SignInError {
    match e {
        FactorError::Store(e) => SignInError::Store(e),
        other => internal("read the account's second factors", other),
    }
}

/// What the rules weigh beside the authentication: the pass earned by
/// solving the CAPTCHA this sign-in was asked for, and the client's
/// User-Agent.
#[derive(Default, Clone, Copy)]
pub struct AttemptContext<'a> {
    pub captcha_pass: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

/// What a first factor proved, as the sign-in read it: its session, or what
/// its pending context completes into, commits only while that still holds.
#[derive(Debug, Clone, Copy)]
pub enum ProvedFirstFactor<'a> {
    /// A credential the account holds.
    Credential(&'a CredentialFence),
    /// The link of the account an upstream provider verified.
    UpstreamLink(&'a UpstreamLinkFence),
}

impl<'a> ProvedFirstFactor<'a> {
    fn proof(self) -> SignInProof<'a> {
        match self {
            Self::Credential(fence) => SignInProof::Credential(fence),
            Self::UpstreamLink(link) => SignInProof::UpstreamLink(link),
        }
    }
}

/// How a full sign-in authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMethod {
    Password,
    /// A passkey assertion: whether the authenticator verified the user, and
    /// the RFC 8176 method of the key that asserted (`hwk` / `swk`).
    Passkey {
        user_verified: bool,
        key_amr: &'static str,
    },
    /// An upstream identity provider verified the user: SID verified no
    /// method itself.
    Upstream,
}

impl LoginMethod {
    /// The assurance this sign-in establishes.
    pub fn auth_level(self, passkey_satisfies_mfa: bool) -> AuthLevel {
        match self {
            Self::Password => implied_auth_level("opaque", passkey_satisfies_mfa, false),
            Self::Passkey { user_verified, .. } => {
                implied_auth_level("webauthn", passkey_satisfies_mfa, user_verified)
            }
            Self::Upstream => AuthLevel::Basic,
        }
    }

    /// The method name the sign-in rules weigh.
    pub fn name(self) -> &'static str {
        match self {
            Self::Password => "opaque",
            Self::Passkey { .. } => "webauthn",
            Self::Upstream => "upstream",
        }
    }

    /// The `amr` values (RFC 8176 §2) the session records for this sign-in.
    pub fn amr(self) -> Vec<String> {
        match self {
            Self::Password => vec!["pwd".to_string()],
            Self::Passkey {
                user_verified,
                key_amr,
            } => sid_authn::webauthn::passkey_amr(key_amr, user_verified)
                .iter()
                .map(|m| m.to_string())
                .collect(),
            // RFC 8176 §1: only methods SID itself verified are named.
            Self::Upstream => Vec::new(),
        }
    }

    /// Who signed the user in when SID did not: an upstream provider for
    /// [`Self::Upstream`], nobody for a method SID verified itself.
    pub fn external_sign_in(self) -> Option<sid_core::models::ExternalSignIn> {
        match self {
            Self::Upstream => Some(sid_core::models::ExternalSignIn::Upstream),
            Self::Password | Self::Passkey { .. } => None,
        }
    }
}

/// A completed first-factor sign-in: its credential, and when it is a
/// pending context the second factors that complete it or may be enrolled
/// first (`StepUpMethod` values) with a browser's CSRF token.
pub struct FirstFactorSignedIn {
    pub signed_in: SignedIn,
    pub second_factors: Vec<i32>,
    pub enrollable_factors: Vec<i32>,
    pub browser_csrf: Option<String>,
}

impl FirstFactorSignedIn {
    /// A full session, owing nothing.
    pub fn signed_in(signed_in: SignedIn) -> Self {
        Self {
            signed_in,
            second_factors: Vec::new(),
            enrollable_factors: Vec::new(),
            browser_csrf: None,
        }
    }

    /// Whether this is a pending sign-in: a factor to give or to register
    /// comes before its full session.
    pub fn is_pending(&self) -> bool {
        !(self.second_factors.is_empty() && self.enrollable_factors.is_empty())
    }
}

/// The operation a sign-in completes, whose result is its delivery sealed
/// for a lost response: the session commits with that completion, and a
/// repeat of the operation finds it instead of a second session.
pub struct RetainedSignIn<'a> {
    pub keys: &'a dyn sid_keys::KeyManager,
    /// The completions of this kind of sign-in, and the method each names.
    pub namespace: &'static str,
    pub method: &'static str,
    pub completion_key: OperationKey,
    /// The sealing context: this operation of this issuer.
    pub context: String,
    /// The end of the operation; the delivery is never redelivered after.
    pub deadline: Timestamp,
    /// The operation's significant inputs: a repeat must present them again.
    pub inputs: Vec<u8>,
}

/// The significant inputs of an admitted sign-in committed under
/// `assignment`: a repeat is the same operation only under the same
/// assignment, so one retired and linked again never receives the earlier
/// session.
pub fn admitted_inputs(assignment: PrincipalAssignmentFence) -> Vec<u8> {
    format!(
        "{}:{}:{}",
        assignment.profile, assignment.principal.0, assignment.revision
    )
    .into_bytes()
}

/// The namespace of admitted sign-ins' completions.
pub const ADMITTED_NAMESPACE: &str = "admitted-sign-in";

/// The method name an admitted sign-in's completion records.
pub const ADMITTED_METHOD: &str = "admitted_sign_in";

/// What signing in uses, handed over by the host.
pub struct SignInParts {
    pub storage: Arc<dyn StorageBackend>,
    /// Signs the access tokens native clients receive and bearer step-ups
    /// rotate. `None` for a host serving browsers alone: browsers sign in
    /// with the session cookie and CSRF token, and a native client or a
    /// bearer step-up is refused with [`SignInError::BearerNotServed`].
    pub jwt: Option<Arc<JwtService>>,
    pub revocation: Arc<RevocationCache>,
    /// The issuer whose events announce sessions and security reactions.
    pub issuer: String,
    pub anomaly: Arc<AnomalyDetector>,
    pub ip_intelligence: Arc<IpIntelligenceAggregator>,
    pub geoip: Arc<GeoIpChain>,
    /// Which sign-in each CAPTCHA was asked of, and the passes earned.
    pub captcha_gate: CaptchaGate,
    pub captcha_provider: Arc<dyn CaptchaProvider>,
    /// Runs the OPAQUE sign-ins against the stored password files.
    pub opaque: Arc<OpaqueRouter>,
    /// Opens the sealed password files and seals the kept sign-in state.
    pub keys: Arc<dyn sid_keys::KeyManager>,
    /// Whether the installation has a WebAuthn relying party: without one no
    /// passkey is offered, and a sign-in only a passkey could complete is
    /// refused with [`SignInError::PasskeysNotConfigured`].
    pub passkeys: bool,
}

/// How long a started password sign-in may be finished.
const LOGIN_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// The pending second-factor context a sign-in completes: it ends in the
/// session's commit, which spends what its factor spends and stores the
/// passkey that spend let it register.
struct Completing<'a> {
    id: SessionId,
    end: &'a SessionEnd,
    spend: Option<FactorSpend>,
    binds: Option<sid_core::models::Credential>,
}

/// Signing users in for one authority, at one of its issuers: the issuer's
/// session cookie is the only one it sets and reads, and its sessions are
/// found by that cookie alone. A copy shares everything else.
#[derive(Clone)]
pub struct SignIn {
    shared: Arc<Shared>,
    /// The installation's security policy: session lifetime and limit, how
    /// native sessions renew, whether a passkey satisfies MFA.
    policy: Arc<SecurityPolicy>,
    /// The issuer's session cookie.
    cookie: BrowserCookie,
}

/// What an authority's sign-ins share at every issuer of it.
struct Shared {
    storage: Arc<dyn StorageBackend>,
    jwt: Option<Arc<JwtService>>,
    revocation: Arc<RevocationCache>,
    issuer: String,
    anomaly: Arc<AnomalyDetector>,
    ip_intelligence: Arc<IpIntelligenceAggregator>,
    geoip: Arc<GeoIpChain>,
    captcha_gate: CaptchaGate,
    captcha_provider: Arc<dyn CaptchaProvider>,
    opaque: Arc<OpaqueRouter>,
    keys: Arc<dyn sid_keys::KeyManager>,
    /// Whether passkey ceremonies can run here.
    passkeys: bool,
    /// Password sign-ins between start and finish.
    logins: ChallengeStore<PendingSignIn<ProfileId>>,
    /// The credential each pending second-factor context's first factor
    /// proved, keyed by the context: its completion commits only while that
    /// credential is unchanged.
    first_factor_proofs: FirstFactorProofs,
}

impl SignIn {
    /// Sign-in under the CE default policy with the default cookie.
    pub fn new(parts: SignInParts) -> Self {
        let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = parts.storage.clone();
        Self {
            shared: Arc::new(Shared {
                logins: ChallengeStore::new(
                    ceremonies.clone(),
                    parts.keys.clone(),
                    "opaque-login",
                    LOGIN_TTL,
                ),
                first_factor_proofs: FirstFactorProofs::new(
                    ceremonies,
                    parts.keys.clone(),
                    LOGIN_TTL,
                ),
                opaque: parts.opaque,
                keys: parts.keys,
                passkeys: parts.passkeys,
                storage: parts.storage,
                jwt: parts.jwt,
                revocation: parts.revocation,
                issuer: parts.issuer,
                anomaly: parts.anomaly,
                ip_intelligence: parts.ip_intelligence,
                geoip: parts.geoip,
                captcha_gate: parts.captcha_gate,
                captcha_provider: parts.captcha_provider,
            }),
            policy: Arc::new(SecurityPolicy::ce_default()),
            cookie: BrowserCookie::default(),
        }
    }

    /// The same sign-ins at the issuer whose session cookie is `cookie`.
    #[must_use]
    pub fn at_issuer_of(&self, cookie: BrowserCookie) -> Self {
        Self {
            shared: self.shared.clone(),
            policy: self.policy.clone(),
            cookie,
        }
    }

    /// Apply `policy` to every later sign-in.
    pub fn set_policy(&mut self, policy: SecurityPolicy) {
        self.policy = Arc::new(policy);
    }

    /// The security policy sign-ins follow.
    pub fn policy(&self) -> &SecurityPolicy {
        &self.policy
    }

    /// Name the base issuer's session cookie `cookie`.
    pub fn set_cookie(&mut self, cookie: BrowserCookie) {
        self.cookie = cookie;
    }

    /// The session cookie of the issuer these sign-ins are at.
    pub fn cookie(&self) -> &BrowserCookie {
        &self.cookie
    }

    /// The attempt counters and lockout.
    pub fn anomaly(&self) -> &AnomalyDetector {
        &self.shared.anomaly
    }

    /// The signer of the bearer tokens; refused on a host serving browsers
    /// alone.
    pub(crate) fn jwt(&self) -> Result<&JwtService, SignInError> {
        self.shared
            .jwt
            .as_deref()
            .ok_or(SignInError::BearerNotServed)
    }

    /// Seconds an access token this host issues lives; refused on a host
    /// serving browsers alone.
    pub fn access_token_lifetime(&self) -> Result<i64, SignInError> {
        Ok(self.jwt()?.issuance().access_token_ttl_secs())
    }

    /// Whether this host delivers to `client`: a browser always, a native
    /// client only with a token signer. Checked before anything is spent or
    /// rotated: before a native refresh looks up its generation, before a
    /// second factor's code is judged, and again by the delivery before its
    /// commit.
    pub fn serves(&self, client: CeremonyClient) -> Result<(), SignInError> {
        match client {
            CeremonyClient::Browser => Ok(()),
            CeremonyClient::Native => self.jwt().map(|_| ()),
        }
    }

    /// The store the sign-ins read and commit to.
    pub(crate) fn storage(&self) -> &Arc<dyn StorageBackend> {
        &self.shared.storage
    }

    /// The keys that open and seal the stored password files.
    pub(crate) fn keys(&self) -> &dyn sid_keys::KeyManager {
        self.shared.keys.as_ref()
    }

    /// The OPAQUE server the stored password files are proven against.
    pub(crate) fn opaque(&self) -> &OpaqueRouter {
        &self.shared.opaque
    }

    /// Stops revoked sessions' access tokens in every process.
    pub(crate) fn revocation(&self) -> &RevocationCache {
        &self.shared.revocation
    }

    /// The mailbox login mail for the email key `key` goes to on `profile`,
    /// the account it routes to: the address in the spelling that profile
    /// bound it with (its binding's contact, which registration, import and
    /// directory provisioning each record with the binding), never another
    /// spelling of the key. `None` when that binding records no such
    /// contact: a lost spelling is not inferred from the key.
    pub async fn login_mail_destination(
        &self,
        profile: ProfileId,
        key: &str,
    ) -> Result<Option<String>, SignInError> {
        use sid_core::models::principal::PrincipalType;
        let principals = self
            .shared
            .storage
            .get_principals_by_profile(profile)
            .await?;
        let Some(contact) = principals
            .iter()
            .find(|p| p.principal_type == PrincipalType::Email && p.value == key)
            .and_then(|p| p.source_email_id)
        else {
            return Ok(None);
        };
        Ok(self
            .shared
            .storage
            .get_profile_email(contact)
            .await?
            .filter(|email| email.profile_id == profile)
            .map(|email| email.email))
    }

    /// Which sign-in each CAPTCHA was asked of, and the passes earned.
    pub fn captcha_gate(&self) -> &CaptchaGate {
        &self.shared.captcha_gate
    }

    /// The CAPTCHA provider the rules ask challenges of.
    pub fn captcha_provider(&self) -> &dyn CaptchaProvider {
        self.shared.captcha_provider.as_ref()
    }

    /// Run the rules for `profile_id`'s verified sign-in under
    /// `requirements`: the session they admit, of the kind its
    /// authentication may become. A sign-in becomes evidence for later ones
    /// only once its full session commits.
    pub async fn evaluate(
        &self,
        profile_id: ProfileId,
        client_ip: Option<IpAddr>,
        (authentication, context): (AttemptAuthentication<'_>, AttemptContext<'_>),
        requirements: &LoginRequirements,
    ) -> Result<AdmittedSession<ProfileId>, SignInError> {
        let requirements = self.for_account(requirements, profile_id).await?;
        let device = context.user_agent.map(device_id);
        let attempt = attempt(client_ip, authentication, context);
        let (_, admitted) = sid_authn::sign_in_security::evaluate(
            &Rules(self),
            &profile_id,
            attempt,
            &requirements,
        )
        .await
        .map_err(|refusal| {
            if self.owes_unserved_registration(&refusal, &requirements) {
                SignInError::PasskeysNotConfigured
            } else {
                refusal.into()
            }
        })?;
        Ok(admitted.from_device(device, None))
    }

    /// Whether `refusal` asks for the passkey `requirements` make the account
    /// register, which it cannot do here. Audit enforcement asks for none.
    fn owes_unserved_registration(
        &self,
        refusal: &SignInRefusal,
        requirements: &LoginRequirements,
    ) -> bool {
        !self.shared.passkeys
            && requirements.enforcement != EnforcementMode::Audit
            && matches!(refusal, SignInRefusal::StepUp(unmet) if unmet.passkey_enrollment)
    }

    /// The answer to a sign-in refused with `refusal` after none of the
    /// account's factors could complete it: that passkeys are not configured
    /// where only one could, `refusal` itself otherwise.
    fn no_factor_completes(
        &self,
        refusal: SignInRefusal,
        requirements: &LoginRequirements,
    ) -> SignInError {
        let only_a_passkey = self.owes_unserved_registration(&refusal, requirements)
            || !self.shared.passkeys
                && matches!(&refusal, SignInRefusal::StepUp(unmet)
                    if crate::second_factor::a_passkey_can_meet(unmet));
        if only_a_passkey {
            SignInError::PasskeysNotConfigured
        } else {
            refusal.into()
        }
    }

    /// [`Self::evaluate`] for a sign-in that may wait for a step-up it owes:
    /// the session the rules admit, or the step-up owed with the pending
    /// context they decided for it.
    pub async fn evaluate_or_await(
        &self,
        profile_id: ProfileId,
        client_ip: Option<IpAddr>,
        (authentication, context): (AttemptAuthentication<'_>, AttemptContext<'_>),
        requirements: &LoginRequirements,
    ) -> Result<Evaluated<ProfileId>, SignInError> {
        let requirements = self.for_account(requirements, profile_id).await?;
        let device = context.user_agent.map(device_id);
        let attempt = attempt(client_ip, authentication, context);
        Ok(
            match sid_authn::sign_in_security::evaluate_or_await(
                &Rules(self),
                &profile_id,
                attempt,
                &requirements,
            )
            .await?
            {
                Evaluated::Admitted(admission, admitted) => {
                    Evaluated::Admitted(admission, admitted.from_device(device, None))
                }
                Evaluated::Owed { owed, pending } => Evaluated::Owed {
                    owed,
                    pending: pending.from_device(device, None),
                },
            },
        )
    }

    /// `requirements` for a sign-in of `profile_id`, with the protection its
    /// active credentials establish here, the credential owner.
    pub async fn for_account(
        &self,
        requirements: &LoginRequirements,
        profile_id: ProfileId,
    ) -> Result<LoginRequirements, SignInError> {
        Ok(requirements
            .clone()
            .for_profile(self.shared.storage.as_ref(), profile_id)
            .await?)
    }

    /// The same rules for a repeat of a sign-in already admitted and
    /// recorded from `admitted_from`: judged on its own request, recorded as
    /// no further sign-in.
    pub async fn check(
        &self,
        profile_id: ProfileId,
        client_ip: Option<IpAddr>,
        (authentication, context): (AttemptAuthentication<'_>, AttemptContext<'_>),
        requirements: &LoginRequirements,
        admitted_from: Option<IpAddr>,
    ) -> Result<(), SignInError> {
        let requirements = self.for_account(requirements, profile_id).await?;
        let attempt = attempt(client_ip, authentication, context);
        Ok(sid_authn::sign_in_security::check(
            &Rules(self),
            &profile_id,
            attempt,
            &requirements,
            admitted_from,
        )
        .await?)
    }

    /// The same rules for a sign-in that proved its first factor by `method`
    /// at `assurance`, under `requirements`: admitted, or, when it owes the
    /// requirements or an anomaly rule's step-up and a second factor the
    /// account has enrolled (or may enroll first) answers that, awaiting the
    /// factor.
    pub async fn first_factor(
        &self,
        profile_id: ProfileId,
        client_ip: Option<IpAddr>,
        (method, assurance): (LoginMethod, AuthLevel),
        context: AttemptContext<'_>,
        requirements: &LoginRequirements,
    ) -> Result<FirstFactor<ProfileId>, SignInError> {
        self.judge_first_factor(
            profile_id,
            client_ip,
            (method, assurance),
            context,
            requirements,
            Judged::Fresh,
        )
        .await
        .map(|(admission, _)| admission)
    }

    /// [`Self::first_factor`], recording the admitted sign-in as evidence
    /// or, for a sign-in already recorded and decided again, judging it
    /// without recording it twice; with what admitted it (nothing known for
    /// a sign-in that owes its second factor).
    async fn judge_first_factor(
        &self,
        profile_id: ProfileId,
        client_ip: Option<IpAddr>,
        (method, assurance): (LoginMethod, AuthLevel),
        context: AttemptContext<'_>,
        requirements: &LoginRequirements,
        judged: Judged,
    ) -> Result<(FirstFactor<ProfileId>, Admission), SignInError> {
        // The factors are chosen under the same requirements the rules
        // decide on: with the account's protection.
        let requirements = &self.for_account(requirements, profile_id).await?;
        let amr = method.amr();
        let authentication = match method {
            LoginMethod::Upstream => AttemptAuthentication::Upstream {
                assurance,
                amr: &amr,
            },
            LoginMethod::Password | LoginMethod::Passkey { .. } => AttemptAuthentication::Local {
                method: method.name(),
                assurance,
                amr: &amr,
            },
        };
        let credentials: &dyn CredentialStore<Owner = ProfileId> = self.shared.storage.as_ref();
        let device = context.user_agent.map(device_id);
        let (decision, admission) = sid_authn::sign_in_security::first_factor(
            &Rules(self),
            credentials,
            &profile_id,
            attempt(client_ip, authentication, context),
            requirements,
            // Whether a passkey counts as two factors is the policy's in
            // force for this decision, not the installation's starting one.
            requirements.passkey_satisfies_mfa,
            judged,
        )
        .await
        .map_err(|refusal| match refusal {
            FirstFactorRefusal::Rules(refusal) => self.no_factor_completes(refusal, requirements),
            FirstFactorRefusal::Factors(e) => factor_failure(e),
        })?;
        let decision = match decision {
            FirstFactor::Admitted(session) => {
                FirstFactor::Admitted(session.from_device(device, None))
            }
            // A second factor would only lead to the registration this
            // installation cannot run: refused now, with no pending sign-in.
            FirstFactor::AwaitsSecondFactor { .. }
                if !self.shared.passkeys
                    && requirements.passkey_enrollment
                    && requirements.enforcement != EnforcementMode::Audit =>
            {
                return Err(SignInError::PasskeysNotConfigured);
            }
            FirstFactor::AwaitsSecondFactor {
                factors,
                enrollable,
                pending,
            } => FirstFactor::AwaitsSecondFactor {
                factors,
                enrollable,
                pending: pending.from_device(device, None),
            },
        };
        Ok((decision, admission))
    }

    /// Record `profile_id`'s sign-in from `client_ip`, the address the rules
    /// judged at its first factor, as evidence for later sign-ins once its
    /// full session committed.
    pub async fn record_completed(&self, profile_id: ProfileId, client_ip: Option<IpAddr>) {
        sid_authn::sign_in_security::record_signed_in(&Rules(self), &profile_id, client_ip).await;
    }

    /// Refuse a sign-in attempt while `identity` is locked out. Checked before
    /// any password work and for known and unknown identities alike, so a
    /// lockout neither lets guessing continue nor confirms a guess.
    pub async fn refuse_if_locked(&self, identity: &str) -> Result<(), SignInError> {
        let locked = self
            .shared
            .anomaly
            .lockout_active(identity)
            .await
            .map_err(unavailable)?;
        if locked {
            return Err(
                SignInRefusal::TooManyAttempts(self.shared.anomaly.lockout_duration()).into(),
            );
        }
        Ok(())
    }

    /// Count a failed sign-in attempt (brute force and stuffing limits). An
    /// attempt that cannot be counted refuses the request: an uncounted
    /// guess would never reach the lockout.
    pub async fn record_failed_login(
        &self,
        identity: &str,
        client_ip: Option<IpAddr>,
    ) -> Result<(), SignInError> {
        self.shared
            .anomaly
            .record_failed_attempt(identity)
            .await
            .map_err(unavailable)?;
        self.record_failed_from(client_ip).await
    }

    /// Count a failed attempt against its source address only: the stuffing
    /// limit and the address's reputation, not any account's sign-in budget.
    pub async fn record_failed_from(&self, client_ip: Option<IpAddr>) -> Result<(), SignInError> {
        self.record_ip_attempt(client_ip).await?;
        self.record_failed_reputation(client_ip).await;
        Ok(())
    }

    /// Record a failed proof from `client_ip` in the address's reputation.
    pub async fn record_failed_reputation(&self, client_ip: Option<IpAddr>) {
        if let Some(ip) = client_ip
            && let Err(e) = self
                .shared
                .storage
                .record_ip_reputation_event(&ip.to_string(), false)
                .await
        {
            // Reputation is advisory evidence for later scoring, not a limit.
            warn!(error = %e, "failed to record IP reputation event");
        }
    }

    /// Count an attempt from `client_ip` against the stuffing limit.
    pub async fn record_ip_attempt(&self, client_ip: Option<IpAddr>) -> Result<(), SignInError> {
        match client_ip {
            Some(ip) => self
                .shared
                .anomaly
                .record_ip_attempt(ip)
                .await
                .map_err(unavailable),
            None => Ok(()),
        }
    }

    /// Publish a security event for an anomaly rule's reaction, and keep it
    /// for the dashboard (best effort).
    async fn security_event(
        &self,
        profile_id: ProfileId,
        rule: &str,
        reaction: &str,
        reason: &str,
        client_ip: Option<IpAddr>,
    ) {
        let event_type = match rule {
            "brute_force" | "brute_force_lockout" => event_types::SECURITY_BRUTE_FORCE,
            "country_restriction" => event_types::SECURITY_COUNTRY_BLOCKED,
            "tor_exit" => event_types::SECURITY_TOR_BLOCKED,
            "datacenter_ip" => event_types::SECURITY_DATACENTER_IP,
            "location_switch" => event_types::SECURITY_LOCATION_SWITCH,
            _ => event_types::SECURITY_SUSPICIOUS_LOGIN,
        };
        let event = Event::new(&self.shared.issuer, event_type)
            .with_subject(format!("profile/{}", profile_id))
            .with_data(serde_json::json!({
                "rule": rule,
                "reaction": reaction,
                "reason": reason,
                "ip": client_ip.map(|ip| ip.to_string()),
            }));
        // No state change carries a refused attempt, so its event is relayed
        // as work of its own; a full backlog drops it with a warning, the
        // anomaly record below still keeps the attempt.
        if let Err(e) = sid_authn::event_relay::relay_observed(&*self.shared.storage, &event).await
        {
            warn!("Failed to relay security event: {}", e);
        }
        let risk_score = match rule {
            "brute_force" | "brute_force_lockout" => 95,
            "credential_stuffing" => 90,
            "country_restriction" => 50,
            "tor_exit" => 80,
            "datacenter_ip" => 60,
            "new_device_ip" => 30,
            _ => 50,
        };
        let record = sid_core::models::AnomalyEventRecord::new(
            rule, profile_id, client_ip, reason, risk_score, reaction,
        );
        if let Err(e) = self.shared.storage.save_anomaly_event(&record).await {
            warn!("Failed to persist anomaly event: {}", e);
        }
    }

    /// The browser's IdP session, by the secret this authority's session
    /// cookie carries among `cookies` (the `Cookie` header values); `None`
    /// without one, or for a secret no session holds.
    pub async fn browser_session<'c>(
        &self,
        cookies: impl IntoIterator<Item = &'c str>,
    ) -> Result<Option<Session>, SignInError> {
        let Some(presented) = self.cookie.presented_session(cookies) else {
            return Ok(None);
        };
        Ok(self
            .shared
            .storage
            .get_session_by_browser_secret(&presented)
            .await?)
    }

    /// The lifetime left of the browser's own live `session`, a sign-in a
    /// completion already delivered by its cookie, answered again without
    /// any effect: only while the account can sign in and the session meets
    /// the requirements `login_policy` states now.
    pub async fn current_sign_in(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        session: &Session,
    ) -> Result<i64, SignInError> {
        if session.is_expired() || session.awaits_second_factor() {
            return Err(SignInError::SessionEnded);
        }
        self.shared
            .storage
            .get_profile(session.profile_id)
            .await?
            .filter(|profile| profile.status.can_authenticate())
            .ok_or(SignInError::SessionEnded)?;
        let requirements = self
            .for_account(
                &organization_requirements(login_policy).await?,
                session.profile_id,
            )
            .await?;
        if let sid_authn::login_policy::LoginDecision::StepUp(unmet) =
            requirements.decide(session, Timestamp::now())
        {
            return Err(SignInRefusal::StepUp(unmet).into());
        }
        Ok(session
            .expires_at
            .duration_since(Timestamp::now())
            .as_secs())
    }

    /// Whether the session `session_id` is still valid, as `caller` may ask:
    /// someone else's session answers exactly like an unknown one; the owner
    /// and the expiry are told only for a valid session.
    pub async fn validate_session(
        &self,
        caller: &sid_authn::caller::Caller,
        session_id: SessionId,
    ) -> Result<sid_proto::sid::v1::ValidateSessionResponse, SignInError> {
        let invalid = sid_proto::sid::v1::ValidateSessionResponse {
            valid: false,
            profile_id: None,
            scopes: vec![],
            expires_at: None,
        };
        match self.shared.storage.get_session(session_id).await? {
            Some(session) if caller.require_self_or_admin(session.profile_id).is_ok() => {
                if session.expires_at <= Timestamp::now() {
                    return Ok(invalid);
                }
                Ok(sid_proto::sid::v1::ValidateSessionResponse {
                    valid: true,
                    profile_id: Some(session.profile_id.into()),
                    scopes: vec![],
                    expires_at: Some(crate::wire::to_timestamp(session.expires_at)),
                })
            }
            _ => Ok(invalid),
        }
    }

    /// The sign-in methods offered for `principal`. The answer reads no
    /// account: it is the same for every identifier of a type, so it cannot
    /// tell whether one has an account (WebAuthn Level 3 §14.6.2); each
    /// method's own step refuses an unknown account like a wrong secret.
    /// Password sign-in is always served; passkeys, through the discoverable
    /// flow, where the installation has a relying party; magic links only with
    /// `magic_links`, and only to an email address.
    pub fn sign_in_methods(
        &self,
        principal: &str,
        magic_links: bool,
    ) -> Result<sid_proto::sid::v1::ResolvePrincipalResponse, SignInError> {
        let handle = sid_authn::normalize::normalize_principal(principal)
            .map_err(|e| SignInError::InvalidIdentifier(e.to_string()))?;
        let mut available_methods = local_sign_in_methods(self.shared.passkeys);
        if magic_links
            && handle.principal_type.to_principal_type()
                == sid_core::models::principal::PrincipalType::Email
        {
            available_methods.push("magic_link".to_string());
        }
        Ok(sid_proto::sid::v1::ResolvePrincipalResponse { available_methods })
    }

    /// Whether `session` may authorize an application at `now`: not
    /// expired, not provisional, and used within the installation's idle
    /// limit.
    pub fn authorizes(&self, session: &Session, now: Timestamp) -> bool {
        if session.expires_at <= now || session.is_provisional {
            return false;
        }
        match self.policy.session.idle_timeout_hours {
            0 => true,
            hours => {
                let last = session.last_activity_at.unwrap_or(session.created_at);
                now.duration_since(last) <= SignedDuration::from_hours(i64::from(hours))
            }
        }
    }

    /// A full session of `profile_id` from `ip_address`, for the
    /// installation's absolute lifetime when it sets one, with the sign-in
    /// scopes; its authentication is the caller's to set.
    pub fn new_session(&self, profile_id: ProfileId, ip_address: Option<IpAddr>) -> Session {
        let mut session = Session::new(
            profile_id,
            ip_address,
            Timestamp::now() + self.session_lifetime(),
        );
        session.scopes = vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ];
        session
    }

    /// The active account `identifier` (email, phone or username) signs in
    /// to: only through the principal's explicit assignment, and only under
    /// the current email key revision; `None` when none may, whatever the
    /// reason, so the answer does not reveal the state of the address.
    pub async fn resolve_profile(&self, identifier: &str) -> Result<Option<Profile>, SignInError> {
        let handle = sid_authn::normalize::normalize_principal(identifier)
            .map_err(|e| SignInError::InvalidIdentifier(e.to_string()))?;
        Ok(resolve_handle(self.shared.storage.as_ref(), &handle).await?)
    }

    /// The account [`Self::resolve_profile`] finds, with the assignment that
    /// routed `identifier` to it, for a sign-in that commits only under that
    /// assignment.
    pub async fn resolve_assigned(
        &self,
        identifier: &str,
    ) -> Result<Option<(Profile, PrincipalAssignmentFence)>, SignInError> {
        let handle = sid_authn::normalize::normalize_principal(identifier)
            .map_err(|e| SignInError::InvalidIdentifier(e.to_string()))?;
        let storage = self.shared.storage.as_ref();
        // Read before the account it routes to: an assignment that changes in
        // between is refused at the commit, never taken for the one resolved.
        let assignment = storage
            .get_principal_by_value(
                handle.principal_type.to_principal_type(),
                &handle.normalized,
            )
            .await?
            .as_ref()
            .and_then(PrincipalAssignmentFence::of);
        let profile = resolve_handle(storage, &handle).await?;
        Ok(profile
            .zip(assignment)
            .filter(|(profile, assignment)| assignment.profile == profile.id))
    }

    /// The OPAQUE password file of `credential`, opened, with its curve and
    /// setup, and
    /// the credential's data as the store holds it afterwards.
    pub async fn stored_password(
        &self,
        credential: &Credential,
    ) -> Result<(StoredCredential, CredentialData), SignInError> {
        use sid_authn::sealed_secret::StoredPasswordError;
        sid_authn::sealed_secret::stored_password(
            self.shared.keys.as_ref(),
            self.shared.storage.as_ref(),
            credential,
        )
        .await
        .map_err(|e| match e {
            StoredPasswordError::Storage(e) => SignInError::Store(e),
            e @ (StoredPasswordError::NoCurve(_)
            | StoredPasswordError::UnknownCurve { .. }
            | StoredPasswordError::NoSetup(_)) => internal("read OPAQUE configuration", e),
            StoredPasswordError::Sealed(e) => internal("open OPAQUE envelope", e),
        })
    }

    /// Start a password sign-in of `principal` from `client_ip` with the
    /// client's OPAQUE credential request, counted as an attempt before the
    /// answer leaves. A principal nobody holds, or one without a password, is
    /// answered alike (RFC 9807 §10.9).
    pub async fn password_start(
        &self,
        principal: &str,
        credential_request: &[u8],
        client_ip: Option<IpAddr>,
    ) -> Result<Started, SignInError> {
        let host = Passwords {
            sign_in: self,
            client_ip,
        };
        sid_authn::password_sign_in::start(&host, principal, credential_request).await
    }

    /// Finish the password sign-in `login` with the client's credential
    /// finalization: the active account whose password it proved, whose
    /// attempt is then no longer counted, or one refusal for a wrong password
    /// and an unknown account alike.
    pub async fn password_finish(
        &self,
        login: &OpaqueLoginId,
        credential_finalization: &[u8],
        client_ip: Option<IpAddr>,
    ) -> Result<Verified<Profile>, SignInError> {
        let host = Passwords {
            sign_in: self,
            client_ip,
        };
        sid_authn::password_sign_in::finish(&host, login, credential_finalization).await
    }

    /// Complete a first-factor sign-in of `profile` as `decision` decided:
    /// the session, or its pending context with the second factors that
    /// complete it and, for a browser, the CSRF token the completion sends.
    /// A session of a native client that proved the application key
    /// `native_key` gets its refresh generation; a pending context gets none.
    pub async fn complete_first_factor(
        &self,
        profile: &Profile,
        client: CeremonyClient,
        native_key: Option<&str>,
        proved_by: Option<ProvedFirstFactor<'_>>,
        decision: FirstFactor<ProfileId>,
    ) -> Result<FirstFactorSignedIn, SignInError> {
        match decision {
            FirstFactor::Admitted(admitted) => Ok(FirstFactorSignedIn::signed_in(
                self.sign_in(
                    profile,
                    admitted,
                    client,
                    native_key,
                    proved_by.map(ProvedFirstFactor::proof),
                    None,
                )
                .await?,
            )),
            FirstFactor::AwaitsSecondFactor {
                factors,
                enrollable,
                pending,
            } => {
                let requires_anomaly_step_up = matches!(
                    pending.kind(),
                    AdmittedKind::AwaitingSecondFactor {
                        requires_anomaly_step_up: true
                    }
                );
                let (session, fence) = self.decided_session(profile, pending)?;
                // Kept for as long as the context lives, with the step-up the
                // decision owes; a completion that finds none completes
                // nothing.
                let proofs = &self.shared.first_factor_proofs;
                let kept = match proved_by {
                    Some(ProvedFirstFactor::UpstreamLink(link)) => {
                        proofs
                            .keep_upstream(&session, link, requires_anomaly_step_up)
                            .await?
                    }
                    Some(ProvedFirstFactor::Credential(fence)) => {
                        proofs
                            .keep(&session, Some(fence), requires_anomaly_step_up)
                            .await?
                    }
                    None => {
                        proofs
                            .keep(&session, None, requires_anomaly_step_up)
                            .await?
                    }
                };
                if !kept {
                    return Err(SignInError::Expired);
                }
                let (signed_in, browser_csrf) = self
                    .sign_in_pending(
                        profile,
                        session,
                        client,
                        proved_by.map(ProvedFirstFactor::proof),
                        fence,
                        None,
                    )
                    .await?;
                info!(profile = %profile.id, ?factors, ?enrollable, "Sign-in awaits its second factor");
                Ok(FirstFactorSignedIn {
                    signed_in,
                    second_factors: factors.into_iter().map(i32::from).collect(),
                    enrollable_factors: enrollable.into_iter().map(i32::from).collect(),
                    browser_csrf,
                })
            }
        }
    }

    /// The session `admitted` decided for `profile`, with the fence its
    /// commit is held to: a full one takes this installation's lifetime and
    /// scopes. An admission of another account delivers nothing.
    fn decided_session(
        &self,
        profile: &Profile,
        admitted: AdmittedSession<ProfileId>,
    ) -> Result<(Session, Option<ActorFence>), SignInError> {
        if *admitted.owner() != profile.id {
            return Err(internal(
                "deliver a session",
                "the admission is another account's",
            ));
        }
        Ok(admitted.into_session(|owner, ip| self.new_session(owner, ip)))
    }

    /// What `pending`'s first factor proved, while it still holds: it
    /// commits with what the context completes, as in a sign-in that needs
    /// no second factor. A credential replaced or revoked since completes
    /// nothing (`Fenced`), and a context whose proof is gone has ended.
    pub async fn first_factor_fence(
        &self,
        pending: &Session,
    ) -> Result<Option<FirstFactorFence>, SignInError> {
        Ok(self
            .shared
            .first_factor_proofs
            .fence(self.shared.storage.as_ref(), pending)
            .await?)
    }

    /// Whether everything `pending` proved so far still holds (its first
    /// factor and the further factor kept for it): checked before the
    /// registration it owes binds anything.
    pub async fn proofs_hold(&self, pending: &Session) -> Result<(), SignInError> {
        self.first_factor_fence(pending).await?;
        Ok(self
            .shared
            .first_factor_proofs
            .kept_factor_holds(self.shared.storage.as_ref(), pending)
            .await?)
    }

    /// The continuation `pending`'s admitted sign-in returns to; `None` for
    /// a context its own first factor started.
    pub async fn admitted_continuation(
        &self,
        pending: &Session,
    ) -> Result<Option<String>, SignInError> {
        Ok(self
            .shared
            .first_factor_proofs
            .admitted_continuation(pending)
            .await?)
    }

    /// How long a full session lives: the policy's absolute lifetime, a day
    /// when it sets none.
    pub fn session_lifetime(&self) -> SignedDuration {
        match self.policy.session.max_lifetime_hours {
            0 => SignedDuration::from_hours(24),
            hours => SignedDuration::from_hours(i64::from(hours)),
        }
    }

    /// Store `session` and deliver its credential to `client`: the browser
    /// sign-in page gets the IdP session cookie, a fresh secret whose hash
    /// the session stores, and no access token; a native client gets the
    /// session's access token. `proved_by` is what the sign-in proved (a
    /// credential, or the principal assignment its evidence resolved), which
    /// must still hold when the session commits, and `policy` the login
    /// policy it was admitted under, which must too.
    /// A browser sign-in completing `retained` commits with that operation's
    /// completion, its sealed delivery. A native client whose ceremony
    /// proved the application key `native_key` (its JWK thumbprint) also
    /// gets the session's first refresh generation, bound to that key.
    /// `admitted` must be a full session or a mailbox continuation: a pending
    /// context goes through its first factor's keeping, never here.
    pub async fn sign_in(
        &self,
        profile: &Profile,
        admitted: AdmittedSession<ProfileId>,
        client: CeremonyClient,
        native_key: Option<&str>,
        proved_by: Option<SignInProof<'_>>,
        retained: Option<RetainedSignIn<'_>>,
    ) -> Result<SignedIn, SignInError> {
        if matches!(admitted.kind(), AdmittedKind::AwaitingSecondFactor { .. }) {
            return Err(internal(
                "deliver a session",
                "a pending context is no session to sign in with",
            ));
        }
        let (session, policy) = self.decided_session(profile, admitted)?;
        let limit = self.policy.session.max_concurrent_sessions;
        let (owner, client_ip) = (session.profile_id, session.ip_address);
        // A provisional session only continues a sign-in: it is no completed
        // one and becomes no evidence.
        let full = !session.is_provisional;
        let (signed_in, _) = self
            .deliver(
                profile, session, client, native_key, proved_by, policy, limit, None, retained,
            )
            .await?;
        // The full session committed: only now is the sign-in evidence for
        // later ones (a refused or fenced commit records nothing).
        if full {
            self.record_completed(owner, client_ip).await;
        }
        Ok(signed_in)
    }

    /// Sign `profile` in as [`Self::sign_in`] does with the full session
    /// `admitted`, the completion of the pending second-factor context
    /// `pending`: the context ends (owing what its end names) in the
    /// session's own commit, which applies only while the context exists,
    /// spends `spend` and stores the passkey `binds` when given. Its access
    /// tokens stop at once in every process.
    pub async fn complete_pending(
        &self,
        profile: &Profile,
        (pending, end): (&Session, &SessionEnd),
        admitted: AdmittedSession<ProfileId>,
        (client, native_key, proved_by): (CeremonyClient, Option<&str>, Option<SignInProof<'_>>),
        (spend, binds, retained): (
            Option<FactorSpend>,
            Option<sid_core::models::Credential>,
            Option<RetainedSignIn<'_>>,
        ),
    ) -> Result<SignedIn, SignInError> {
        if admitted.kind() != AdmittedKind::Full || *admitted.owner() != pending.profile_id {
            return Err(internal(
                "complete a pending sign-in",
                "the completion is no full session of the pending context's account",
            ));
        }
        let (session, policy) = self.decided_session(profile, admitted)?;
        let limit = self.policy.session.max_concurrent_sessions;
        let (signed_in, _) = self
            .deliver(
                profile,
                session,
                client,
                native_key,
                proved_by,
                policy,
                limit,
                Some(Completing {
                    id: pending.id,
                    end,
                    spend,
                    binds,
                }),
                retained,
            )
            .await?;
        self.shared
            .revocation
            .revoke_session(pending.id.to_string())
            .await
            .map_err(|e| SignInError::Unavailable {
                what: "session revocation",
                cause: e.to_string(),
            })?;
        Ok(signed_in)
    }

    /// The requirements `login_policy` states now, with the account's
    /// protection, when `pending` completed by the second factor `method`
    /// would meet them; the step-up they ask otherwise. A factor spent on
    /// the completion is checked here before it is spent.
    pub async fn second_factor_requirements(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        pending: &Session,
        method: &str,
    ) -> Result<LoginRequirements, SignInError> {
        sid_authn::second_factor::pending::second_factor_requirements(
            &self.pending_host(login_policy),
            pending,
            &method.into(),
        )
        .await
    }

    /// `judging`, a single-use code offered with the method `method` to
    /// complete `pending`, judged in the order every authority keeps
    /// ([`sid_authn::second_factor::pending::judge_single_use_code`]) under
    /// the requirements `login_policy` states now.
    pub async fn judge_single_use_code<T, E>(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        pending: &Session,
        method: &str,
        client_ip: Option<IpAddr>,
        judging: impl std::future::Future<Output = Result<T, E>>,
        is_wrong: impl FnOnce(&E) -> bool,
    ) -> Result<Result<T, E>, SignInError> {
        sid_authn::second_factor::pending::judge_single_use_code(
            &self.pending_host(login_policy),
            &Rules(self),
            pending,
            &method.into(),
            client_ip,
            judging,
            is_wrong,
        )
        .await
    }

    /// `pending` as it stands now when it is still a live context of its
    /// account; otherwise the context `client` proves (with `native_key`),
    /// which may only receive again the sign-in its completion committed.
    pub async fn live_pending(
        &self,
        pending: Session,
        client: CeremonyClient,
        native_key: Option<&str>,
    ) -> Result<Result<Session, CompletedContext>, SignInError> {
        Ok(sid_authn::second_factor::pending::live_pending(
            self.shared.storage.as_ref(),
            pending,
            client,
            native_key,
        )
        .await?)
    }

    /// This authority as the host of its pending second-factor contexts,
    /// under the requirements `login_policy` states.
    fn pending_host<'a>(
        &'a self,
        login_policy: &'a dyn sid_authn::login_policy::LoginPolicySource,
    ) -> PendingHost<'a> {
        PendingHost {
            sign_in: self,
            login_policy,
        }
    }

    /// Complete `pending` with the verified second factor `factor` (RFC
    /// 8176): the login requirements `login_policy` states now are met by
    /// the completed authentication, the first factor's proof still holds,
    /// the pending context ends exactly once and the account gets its
    /// session with a new credential, delivered to `client` (with the
    /// refresh generation bound to `native_key` when it proved one); the
    /// factor's `spend` commits with that session or not at all.
    pub async fn complete_second_factor(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        pending: Session,
        factor: impl Into<sid_authn::second_factor::pending::CompletingFactor<'_>>,
        client: CeremonyClient,
        native_key: Option<&str>,
        spend: Option<FactorSpend>,
    ) -> Result<sid_authn::second_factor::pending::PendingOutcome, SignInError> {
        sid_authn::second_factor::pending::complete_second_factor(
            &self.pending_host(login_policy),
            pending,
            factor,
            client,
            native_key,
            spend,
        )
        .await
    }

    /// Whether the pending sign-in `pending` may register the passkey it
    /// owes now, under the requirements `login_policy` states.
    /// Keep what `pending`'s first factor established, as a first factor
    /// keeps it before the context is delivered: for a test that stores a
    /// pending context itself.
    #[cfg(test)]
    pub(crate) async fn keep_first_factor(&self, pending: &Session) {
        assert!(
            self.shared
                .first_factor_proofs
                .keep(pending, None, false)
                .await
                .unwrap()
        );
    }

    pub async fn may_register_passkey(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        pending: &Session,
    ) -> Result<bool, SignInError> {
        sid_authn::second_factor::pending::may_register_passkey(
            &self.pending_host(login_policy),
            pending,
        )
        .await
    }

    /// Complete the pending sign-in `pending` once it registered the passkey
    /// it owed, delivered to `client` as a second-factor completion is; with
    /// `binds`, the verified passkey not yet stored, bound by that
    /// completion's own commit, or alone where its first assertion is owed
    /// next (see [`sid_authn::second_factor::pending::RegistrationCompletion`]).
    pub async fn complete_registration(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        pending: Session,
        client: CeremonyClient,
        native_key: Option<&str>,
        binds: Option<sid_core::models::Credential>,
    ) -> Result<sid_authn::second_factor::pending::RegistrationCompletion, SignInError> {
        sid_authn::second_factor::pending::complete_registration(
            &self.pending_host(login_policy),
            pending,
            client,
            native_key,
            binds,
        )
        .await
    }

    /// Name `passkey` as the one `pending`'s own registration binds, before
    /// it is bound.
    pub async fn registers(
        &self,
        pending: &Session,
        passkey: sid_core::models::CredentialId,
    ) -> Result<(), SignInError> {
        if !self
            .shared
            .first_factor_proofs
            .registers(pending, passkey)
            .await?
        {
            return Err(SignInError::Expired);
        }
        Ok(())
    }

    /// Whether `session`'s cookie, presented with a pending context's CSRF
    /// token `csrf`, is the one that context's completion installed: only
    /// that completion's result may then be answered again.
    pub async fn installed_by_completion(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        csrf: &str,
        session: &Session,
    ) -> Result<bool, SignInError> {
        sid_authn::second_factor::pending::installed_by_completion(
            &self.pending_host(login_policy),
            csrf,
            session,
        )
        .await
    }

    /// Whether `pending`'s own registration bound the passkey it named.
    pub async fn registered_own_passkey(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        pending: &Session,
    ) -> Result<bool, SignInError> {
        sid_authn::second_factor::pending::registered_own_passkey(
            &self.pending_host(login_policy),
            pending,
        )
        .await
    }

    /// What starting a passkey registration means for `pending` now, under
    /// the requirements `login_policy` states.
    pub(crate) async fn registration_start(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        pending: &Session,
    ) -> Result<sid_authn::second_factor::pending::RegistrationStart, SignInError> {
        sid_authn::second_factor::pending::registration_start(
            &self.pending_host(login_policy),
            pending,
        )
        .await
    }

    /// The sign-in the second factor of `completed` already completed,
    /// delivered again to that context after a lost response: the same
    /// session and credential (and, for a native client, the same first
    /// generation), with no further effect. `None` when no completion of
    /// that context committed, or it is no longer kept. A completion of
    /// another context, an ended or expired session, an account that can no
    /// longer sign in, requirements the session no longer meets, or a native
    /// first generation already rotated deliver nothing.
    pub async fn redeliver_second_factor(
        &self,
        login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
        completed: &CompletedContext,
    ) -> Result<Option<SignedIn>, SignInError> {
        sid_authn::second_factor::pending::redeliver_second_factor(
            &self.pending_host(login_policy),
            completed,
        )
        .await
    }

    /// Whether the native delivery `delivery` retained for `session` may be
    /// handed out again: its first generation still the session's current
    /// one (a client that already renewed with it received it, and retired
    /// credentials are never delivered), and its access token not replaced
    /// and stopped by a later step-up, which would replace the client's
    /// current token with a revoked one.
    async fn native_deliverable(
        &self,
        delivery: &sid_authn::sign_in_delivery::RetainedDelivery,
        session: &Session,
    ) -> Result<bool, SignInError> {
        if let Some(credential) = delivery.refresh_credential() {
            let current = self
                .shared
                .storage
                .native_generation_by_credential(&sid_authn::oauth2::OAuth2Server::hash_token(
                    credential,
                ))
                .await?
                .is_some_and(|generation| {
                    generation.session_id == session.id
                        && generation.state == sid_core::models::NativeGenerationState::Current
                });
            if !current {
                return Ok(false);
            }
        }
        let Some(token) = delivery.bearer_token() else {
            return Ok(true);
        };
        let Ok(claims) = self
            .jwt()?
            .validate_access_token(secrecy::ExposeSecret::expose_secret(token))
        else {
            return Ok(false);
        };
        let revoked = self
            .revocation()
            .is_revoked(&claims.jti, &claims.sid)
            .await
            .map_err(|e| SignInError::Unavailable {
                what: "token revocation",
                cause: e.to_string(),
            })?;
        Ok(!revoked)
    }

    /// Store a sign-in's pending second-factor context and deliver its
    /// credential as [`Self::sign_in`] does, with the CSRF token a browser
    /// completes it with. It takes no place under the session limit: the
    /// session it completes into does. A pending context is never renewable:
    /// it gets no refresh generation, the session completing it does. With
    /// `retained`, the context commits with that operation's completion, its
    /// delivery sealed for a lost response.
    async fn sign_in_pending(
        &self,
        profile: &Profile,
        session: Session,
        client: CeremonyClient,
        proved_by: Option<SignInProof<'_>>,
        policy: Option<ActorFence>,
        retained: Option<RetainedSignIn<'_>>,
    ) -> Result<(SignedIn, Option<String>), SignInError> {
        self.deliver(
            profile, session, client, None, proved_by, policy, 0, None, retained,
        )
        .await
    }

    /// Store `session` under `limit` (completing `pending` when given, with
    /// `retained`'s completion when given) and deliver its credential, with
    /// the browser's encoded CSRF token for a browser and the refresh
    /// generation bound to `native_key` for a native client that proved one.
    #[allow(clippy::too_many_arguments)]
    async fn deliver(
        &self,
        profile: &Profile,
        mut session: Session,
        client: CeremonyClient,
        native_key: Option<&str>,
        proved_by: Option<SignInProof<'_>>,
        policy: Option<ActorFence>,
        limit: u32,
        pending: Option<Completing<'_>>,
        retained: Option<RetainedSignIn<'_>>,
    ) -> Result<(SignedIn, Option<String>), SignInError> {
        // Kept exactly as long as the sealed delivery can be delivered again.
        let completion = |retained: RetainedSignIn<'_>, (sealed, until): (Vec<u8>, Timestamp)| {
            OperationCompletion::new(
                retained.namespace,
                retained.completion_key,
                retained.method,
                &retained.inputs,
                sealed,
            )
            .retained_until(until)
        };
        match client {
            CeremonyClient::Browser => {
                // The new cookie comes with its own CSRF token: the pending
                // context's token proves only that operation, to receive its
                // result again, never an action of the new session.
                let credential = BrowserCredential::bind(&mut session, &self.cookie);
                let csrf = session.browser_csrf.as_ref().map(BrowserCsrf::encode);
                let retained = match retained {
                    Some(retained) => {
                        let sealed = credential
                            .retain(
                                retained.keys,
                                &retained.context,
                                &session,
                                retained.deadline,
                            )
                            .await
                            .map_err(|e| internal("seal the sign-in delivery", e))?;
                        Some(completion(retained, sealed))
                    }
                    None => None,
                };
                self.persist(
                    profile,
                    &session,
                    proved_by,
                    (policy, limit),
                    pending,
                    retained,
                    None,
                )
                .await?;
                Ok((credential.signed_in(&self.cookie, &session), csrf))
            }
            CeremonyClient::Native => {
                // A host without a token signer commits no session it cannot
                // deliver.
                self.serves(client)?;
                // Checked before anything commits: a policy that cannot shape
                // a generation creates no session.
                let first = native_key
                    .map(|key| {
                        NativePolicy::from_session_policy(&self.policy.session)
                            .map(|policy| native_session::first_generation(&session, key, policy))
                            .map_err(|e| internal("read the native session policy", e))
                    })
                    .transpose()?;
                // The token and the first generation exist before the
                // commit, which stores the generation beside the session and
                // the sealed delivery with them: the session, its generation
                // and the answer to a lost response commit together.
                let (token, expires_in) = self.access_token(profile, &session).await?;
                let token_expires_at = Timestamp::now() + SignedDuration::from_secs(expires_in);
                let (generation, refresh) = match first {
                    Some((generation, set)) => (Some(generation), Some(set)),
                    None => (None, None),
                };
                let retained = match retained {
                    Some(retained) => {
                        let sealed = sid_authn::sign_in_delivery::retain_bearer(
                            retained.keys,
                            &retained.context,
                            &session,
                            sid_authn::sign_in_delivery::BearerCredential {
                                token: &token,
                                token_expires_at,
                                refresh: refresh.as_ref(),
                            },
                            retained.deadline,
                        )
                        .await
                        .map_err(|e| internal("seal the sign-in delivery", e))?;
                        Some(completion(retained, sealed))
                    }
                    None => None,
                };
                self.persist(
                    profile,
                    &session,
                    proved_by,
                    (policy, limit),
                    pending,
                    retained,
                    generation,
                )
                .await?;
                Ok((
                    SignedIn {
                        session_id: session.id,
                        expires_in,
                        delivery: Delivery::Bearer { token, refresh },
                    },
                    None,
                ))
            }
        }
    }

    /// An access token for `session` of `profile` and its lifetime in
    /// seconds: no longer than the session's.
    async fn access_token(
        &self,
        profile: &Profile,
        session: &Session,
    ) -> Result<(secrecy::SecretString, i64), SignInError> {
        let sub = profile.id.to_string();
        let roles = sid_authn::account_roles::account_roles(self.shared.storage.as_ref(), profile)
            .await
            .map_err(|e| internal("read the account's roles", e))?;
        let jwt = self.jwt()?;
        let access_token = jwt
            .issue_access_token(
                &sub,
                Some(&sub),
                &roles,
                session,
                &session.scopes,
                None,
                None,
            )
            .map_err(|e| internal("issue access token", e))?;
        // The token expires with the session when the session is shorter.
        let expires_in = jwt.issuance().access_token_ttl_secs().min(
            session
                .expires_at
                .duration_since(Timestamp::now())
                .as_secs(),
        );
        Ok((access_token.into(), expires_in))
    }

    /// A native client's access token for the stored `session` of `profile`,
    /// with `refresh`, the session's refresh generation, beside it when the
    /// client renews the session with one.
    pub async fn native_access(
        &self,
        profile: &Profile,
        session: &Session,
        refresh: Option<NativeCredentialSet>,
    ) -> Result<SignedIn, SignInError> {
        let (token, expires_in) = self.access_token(profile, session).await?;
        Ok(SignedIn {
            session_id: session.id,
            expires_in,
            delivery: Delivery::Bearer { token, refresh },
        })
    }

    /// Store `session` under the concurrent-session `limit` (0: none) and
    /// announce it, while `policy` still holds; with `pending`, as the
    /// completion of that pending context, which ends in the same commit;
    /// with `completion`, committing that keyed operation's completion; with
    /// `generation`, the native session's first generation beside it.
    #[allow(clippy::too_many_arguments)]
    async fn persist(
        &self,
        profile: &Profile,
        session: &Session,
        proved_by: Option<SignInProof<'_>>,
        (policy, limit): (Option<ActorFence>, u32),
        pending: Option<Completing<'_>>,
        completion: Option<OperationCompletion>,
        generation: Option<sid_core::models::NativeGeneration>,
    ) -> Result<(), SignInError> {
        // The storage counts, evicts and inserts in one serialized step, and
        // owes each evicted session's client a logout; the same commit owes
        // the session.created event.
        #[cfg(feature = "telemetry")]
        let audit_start = std::time::Instant::now();
        let created = Event::new(&self.shared.issuer, event_types::SESSION_CREATED)
            .with_subject(format!("session/{}", session.id))
            .with_data(serde_json::json!({
                "profile_id": profile.id.to_string(),
                "session_id": session.id.to_string(),
            }));
        // The record names the client address the session was signed in
        // from, as the session stores it.
        let mut ctx = MutationContext::from(
            AuditEntry::user(
                profile.id.to_string(),
                "session.create",
                session.id.to_string(),
            )
            .with_ip(session.ip_address),
        )
        .with_work(created.relay())
        .for_purpose(sid_core::models::MutationPurpose::SignIn);
        if let Some(fence) = policy {
            ctx = ctx.fenced_by(fence);
        }
        if let Some(completion) = completion {
            ctx = ctx.with_operation(completion);
        }
        if let Some(generation) = generation {
            ctx = ctx.issuing(generation);
        }
        // Every credential check of the sign-in has passed: a test can hold
        // it here, before the commit that must still find the evidence current.
        #[cfg(feature = "test-support")]
        crate::session_commit_barrier::reached().await;
        let stored = match pending {
            Some(Completing {
                id,
                end,
                spend,
                binds,
                ..
            }) => {
                if let Some(spend) = spend {
                    ctx = spend.into_context(ctx);
                }
                self.shared
                    .storage
                    .complete_pending_session(
                        id,
                        end,
                        session,
                        limit,
                        proved_by,
                        binds.as_ref(),
                        ctx,
                    )
                    .await
            }
            None => {
                self.shared
                    .storage
                    .create_session_atomic(session, limit, proved_by, ctx)
                    .await
            }
        };
        let evicted = match stored {
            Ok(evicted) => evicted,
            Err(SidError::Fenced(_)) => return Err(SignInError::Fenced),
            Err(SidError::OperationCompleted(_)) => return Err(SignInError::AlreadyCompleted),
            Err(e) => return Err(e.into()),
        };
        if !evicted.is_empty() {
            info!(
                profile_id = %profile.id,
                evicted_count = evicted.len(),
                "Session limit enforced: evicted oldest sessions"
            );
        }
        // An evicted session's access tokens stop at once in every process.
        // Its revocation committed as owed work with the eviction: one not
        // published now is published by the work runner, and the committed
        // sign-in stands either way (refusing it would revoke nothing).
        for ended in &evicted {
            if let Err(e) = self
                .shared
                .revocation
                .revoke_session(ended.to_string())
                .await
            {
                warn!(session_id = %ended, error = %e, "evicted session revocation left to its owed work");
            }
        }
        #[cfg(feature = "telemetry")]
        {
            use opentelemetry::{KeyValue, global};
            global::meter("sid")
                .f64_histogram("sid_audit_write_seconds")
                .build()
                .record(
                    audit_start.elapsed().as_secs_f64(),
                    &[KeyValue::new("chain_scope", "session")],
                );
        }
        Ok(())
    }
}

/// The active account the normalized principal `handle` signs in to. The
/// explicit assignment is the only route: other claims neither select nor
/// block a subject, an email key of another policy revision routes nobody,
/// and a profile's stored user name or email is not a second route to it.
pub(crate) async fn resolve_handle(
    storage: &dyn StorageBackend,
    handle: &sid_authn::normalize::NormalizedPrincipal,
) -> sid_core::Result<Option<Profile>> {
    let principal_type = handle.principal_type.to_principal_type();
    let Some(profile_id) = storage
        .resolve_sign_in_principal(principal_type, &handle.normalized, handle.key_revision())
        .await?
    else {
        return Ok(None);
    };
    Ok(storage
        .get_profile(profile_id)
        .await?
        .filter(|p| p.status == sid_core::models::ProfileStatus::Active))
}

/// One verified sign-in as the rules see it.
fn attempt<'a>(
    client_ip: Option<IpAddr>,
    authentication: AttemptAuthentication<'a>,
    context: AttemptContext<'a>,
) -> SignInAttempt<'a> {
    SignInAttempt {
        client_ip,
        authentication,
        captcha_pass: context.captcha_pass,
        user_agent: context.user_agent,
    }
}

/// The organization's login requirements as `login_policy` states them; a
/// source that cannot state them refuses rather than leaving a baseline in
/// their place.
pub async fn organization_requirements(
    login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
) -> Result<LoginRequirements, SignInError> {
    requirements_for(login_policy, None).await
}

/// The login requirements of an authentication for `client_id` (none: the
/// organization's) as `login_policy` states them.
pub async fn requirements_for(
    login_policy: &dyn sid_authn::login_policy::LoginPolicySource,
    client_id: Option<&str>,
) -> Result<LoginRequirements, SignInError> {
    login_policy
        .requirements(client_id)
        .await
        .map_err(|e| SignInError::Unavailable {
            what: "login policy",
            cause: e.to_string(),
        })
}

pub(crate) fn unavailable(cause: impl std::fmt::Display) -> SignInError {
    SignInRefusal::Unavailable(cause.to_string()).into()
}

/// The rules' view of a sign-in of a local Profile.
pub(crate) struct Rules<'a>(pub(crate) &'a SignIn);

#[async_trait::async_trait]
impl SignInSecurityHost for Rules<'_> {
    type Owner = ProfileId;
    type Error = SignInRefusal;

    fn history(&self) -> &dyn SignInHistoryStore<Owner = ProfileId> {
        self.0.shared.storage.as_ref()
    }
    fn anomaly(&self) -> &AnomalyDetector {
        &self.0.shared.anomaly
    }
    fn ip_intelligence(&self) -> &IpIntelligenceAggregator {
        &self.0.shared.ip_intelligence
    }
    fn geoip(&self) -> &GeoIpChain {
        &self.0.shared.geoip
    }
    fn captcha_gate(&self) -> &CaptchaGate {
        &self.0.shared.captcha_gate
    }
    fn captcha_provider(&self) -> &dyn CaptchaProvider {
        self.0.shared.captcha_provider.as_ref()
    }

    async fn security_event(
        &self,
        account: &ProfileId,
        rule: &str,
        reaction: &str,
        reason: &str,
        client_ip: Option<IpAddr>,
    ) {
        self.0
            .security_event(*account, rule, reaction, reason, client_ip)
            .await;
    }

    async fn record_ip_reputation(&self, ip: &str) -> sid_core::Result<()> {
        self.0
            .shared
            .storage
            .record_ip_reputation_event(ip, true)
            .await
    }

    /// The address's reputation learns of the failure; it is advisory
    /// evidence for later scoring, not a limit, so a failed write passes.
    async fn record_failed_sign_in(
        &self,
        _account: &ProfileId,
        client_ip: Option<IpAddr>,
    ) -> Result<(), SignInRefusal> {
        if let Some(ip) = client_ip
            && let Err(e) = self
                .0
                .shared
                .storage
                .record_ip_reputation_event(&ip.to_string(), false)
                .await
        {
            warn!(error = %e, "failed to record IP reputation event");
        }
        Ok(())
    }
}

/// One password sign-in request of a local Profile from `client_ip`.
struct Passwords<'a> {
    sign_in: &'a SignIn,
    client_ip: Option<IpAddr>,
}

#[async_trait::async_trait]
impl PasswordSignInHost for Passwords<'_> {
    type Owner = ProfileId;
    type Account = Profile;
    type Error = SignInError;

    fn credentials(&self) -> &dyn CredentialStore<Owner = ProfileId> {
        self.sign_in.shared.storage.as_ref()
    }

    fn opaque(&self) -> &OpaqueRouter {
        &self.sign_in.shared.opaque
    }

    fn pending(&self) -> &ChallengeStore<PendingSignIn<ProfileId>> {
        &self.sign_in.shared.logins
    }

    async fn resolve(&self, principal: &str) -> Result<Option<ProfileId>, SignInError> {
        Ok(self.sign_in.resolve_profile(principal).await?.map(|p| p.id))
    }

    fn anomaly(&self) -> &AnomalyDetector {
        &self.sign_in.shared.anomaly
    }

    fn client_address(&self) -> Option<IpAddr> {
        self.client_ip
    }

    /// CE keeps no per-account activity: a wrong password shows in the
    /// address's reputation alone.
    async fn record_wrong_password(&self, _owner: Option<&ProfileId>) -> Result<(), SignInError> {
        self.sign_in.record_failed_reputation(self.client_ip).await;
        Ok(())
    }

    async fn stored_password(
        &self,
        credential: &Credential<ProfileId>,
    ) -> Result<OpenedPassword, SignInError> {
        let (record, stored) = self.sign_in.stored_password(credential).await?;
        Ok(OpenedPassword { record, stored })
    }

    fn opaque_credential_identifier(&self, credential: &Credential<ProfileId>) -> [u8; 16] {
        credential.opaque_credential_identifier()
    }

    async fn account(&self, owner: &ProfileId) -> Result<Option<Profile>, SignInError> {
        Ok(self.sign_in.shared.storage.get_profile(*owner).await?)
    }
}

impl From<PendingError> for SignInError {
    fn from(e: PendingError) -> Self {
        match e {
            PendingError::SessionEnded => Self::SessionEnded,
            PendingError::Fenced => Self::Fenced,
            PendingError::StepUp(unmet) => SignInRefusal::StepUp(unmet).into(),
            PendingError::AuthenticationFailed => Self::AuthenticationFailed,
            PendingError::State(e) => Self::Ceremony(e),
            PendingError::Store(e) => Self::Store(e),
            e @ (PendingError::Sealed(_) | PendingError::Internal(_)) => {
                internal("a second-factor completion", e)
            }
        }
    }
}

/// A local Profile's pending second-factor context under the requirements
/// `login_policy` states.
struct PendingHost<'a> {
    sign_in: &'a SignIn,
    login_policy: &'a dyn sid_authn::login_policy::LoginPolicySource,
}

#[async_trait::async_trait]
impl PendingSignInHost for PendingHost<'_> {
    type Owner = ProfileId;
    type Error = SignInError;

    fn credentials(&self) -> &dyn CredentialStore<Owner = ProfileId> {
        self.sign_in.shared.storage.as_ref()
    }

    fn grants(&self) -> &dyn sid_plugin::GrantStore<Owner = ProfileId> {
        self.sign_in.shared.storage.as_ref()
    }

    fn operations(&self) -> &dyn sid_plugin::OperationResultStore {
        self.sign_in.shared.storage.as_ref()
    }

    fn keys(&self) -> &dyn sid_keys::KeyManager {
        self.sign_in.shared.keys.as_ref()
    }

    fn cookie(&self) -> &BrowserCookie {
        &self.sign_in.cookie
    }

    fn proofs(&self) -> &FirstFactorProofs {
        &self.sign_in.shared.first_factor_proofs
    }

    fn issuer(&self) -> &str {
        &self.sign_in.shared.issuer
    }

    async fn requirements(
        &self,
        owner: ProfileId,
        client_id: Option<&str>,
    ) -> Result<LoginRequirements, SignInError> {
        self.sign_in
            .for_account(
                &requirements_for(self.login_policy, client_id).await?,
                owner,
            )
            .await
    }

    async fn can_sign_in(&self, owner: ProfileId) -> Result<bool, SignInError> {
        Ok(self
            .sign_in
            .shared
            .storage
            .get_profile(owner)
            .await?
            .is_some_and(|profile| profile.status.can_authenticate()))
    }

    async fn commit(
        &self,
        completion: Completion<'_, ProfileId>,
    ) -> Result<SignedIn, CommitError<SignInError>> {
        let profile = self
            .sign_in
            .shared
            .storage
            .get_profile(completion.pending.profile_id)
            .await
            .map_err(SignInError::from)?
            .filter(|profile| profile.status.can_authenticate())
            .ok_or(SignInError::AuthenticationFailed)?;
        let retained = completion.retained.map(|retained| RetainedSignIn {
            keys: self.sign_in.shared.keys.as_ref(),
            namespace: retained.namespace,
            method: retained.method,
            completion_key: retained.completion_key,
            context: retained.context,
            deadline: retained.deadline,
            inputs: retained.inputs,
        });
        match self
            .sign_in
            .complete_pending(
                &profile,
                (completion.pending, &completion.end),
                completion.admitted,
                (
                    completion.client,
                    completion.native_key,
                    completion.proved_by.as_ref().map(FirstFactorFence::proof),
                ),
                (completion.spend, completion.binds, retained),
            )
            .await
        {
            Ok(signed_in) => Ok(signed_in),
            Err(SignInError::Fenced) => Err(CommitError::Fenced),
            Err(e) => Err(CommitError::Other(e)),
        }
    }

    async fn bearer_deliverable(
        &self,
        delivery: &sid_authn::sign_in_delivery::RetainedDelivery,
        session: &Session,
    ) -> Result<bool, SignInError> {
        self.sign_in.native_deliverable(delivery, session).await
    }

    async fn record_completed(&self, owner: ProfileId, ip_address: Option<IpAddr>) {
        self.sign_in.record_completed(owner, ip_address).await;
    }
}

pub mod captcha;
pub mod completions;

#[cfg(test)]
mod tests;
