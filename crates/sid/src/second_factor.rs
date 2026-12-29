// SPDX-License-Identifier: AGPL-3.0-only
//! Second factors: enrolling a TOTP authenticator and recovery codes,
//! verifying a factor to complete a sign-in's pending context or to step an
//! installation session up, and removing a factor. Each verification spends
//! what it uses (a TOTP step, a recovery code, a passkey assertion) once.

use std::sync::Arc;

use sid_authn::caller::{Caller, CallerError, Verified};
use sid_authn::challenge_store::ChallengeStore;
use sid_authn::credential_enrollment::EnrollmentError;
use sid_authn::login_policy::{LoginPolicySource, Unmet};
use sid_authn::operation::{CommandError, Effect, OperationError};
use sid_authn::second_factor::pending::CompletedContext;
pub use sid_authn::second_factor::pending::PendingOutcome;
use sid_authn::second_factor::{
    FactorCeremonies, FactorError, FactorSpend, RECOVERY_CODE_AMR, TOTP_AMR,
};
use sid_authn::sign_in_delivery::{CeremonyClient, Delivery, SignedIn};
use sid_authn::webauthn::{AssertionPurpose, AssertionResponse, WebAuthnServer};
use sid_core::Error as SidError;
use sid_core::models::session::{AuthLevel, SessionDecayLevel};
use sid_core::models::{
    AuditEntry, Credential, CredentialFence, CredentialId, CredentialType, MutationContext,
    OperationContext, ProfileId, Session, SessionId,
};
use sid_plugin::CredentialStore;
use sid_proto::sid::v1::{
    CompleteStepUpRequest, CompleteStepUpResponse, DeleteMfaCredentialRequest,
    DeleteMfaCredentialResponse, FinishTotpEnrollmentResponse, GenerateRecoveryCodesRequest,
    GenerateRecoveryCodesResponse, StepUpChallenge, StepUpMethod, TotpEnrollmentChallenge,
    complete_step_up_request, step_up_challenge,
};
use tracing::{info, warn};

use crate::sign_in::{SignIn, SignInError};
use crate::wire::{FieldError, wire_id};

/// Why a second-factor step is refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum SecondFactorError {
    #[error("{field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("{0} is required")]
    MissingField(&'static str),
    /// A TOTP authenticator is already enrolled.
    #[error("a TOTP authenticator is already enrolled")]
    AlreadyEnrolled,
    /// The account has no active `0` (a TOTP authenticator, recovery codes,
    /// a passkey, any factor usable for a step-up).
    #[error("no {0} is enrolled")]
    NotEnrolled(&'static str),
    #[error("profile not found")]
    ProfileNotFound(ProfileId),
    /// The `0` ceremony is unknown, expired or another's; it starts again.
    #[error("the {0} expired")]
    Expired(&'static str),
    /// The factor does not verify; one answer whatever the reason.
    #[error("authentication failed")]
    AuthenticationFailed,
    /// The session ended or expired.
    #[error("the session has ended")]
    SessionEnded,
    /// The session is provisional: it is completed, not stepped up.
    #[error("the session is provisional")]
    SessionProvisional(SessionId),
    /// The session was authenticated again in between, or the recovery
    /// code set kept changing under the spend.
    #[error("changed concurrently")]
    ChangedConcurrently,
    /// The session is too old for a step-up: full re-authentication.
    #[error("the session is too old for a step-up")]
    SessionTooOld,
    /// `0` cannot step up a session as old as `1` describes.
    #[error("the step-up method is unavailable")]
    MethodUnavailable(StepUpMethod, &'static str),
    /// The operation needs a stronger session first.
    #[error("a step-up is required")]
    StepUpRequired(Unmet),
    /// A retried recovery code generation whose set was issued: the set's
    /// credential id, recorded with the completion.
    #[error("these recovery codes were already issued")]
    RecoveryCodesIssued(Vec<u8>),
    #[error("credential not found")]
    CredentialNotFound(CredentialId),
    /// The operation is keyed and its request named no operation context;
    /// the host answers with that context's own refusal.
    #[error("the operation context is required")]
    ContextRequired,
    /// The account's last way to sign in stays.
    #[error(transparent)]
    Identity(#[from] crate::identity::IdentityError),
    /// The caller's token may not do this.
    #[error(transparent)]
    Caller(#[from] CallerError),
    /// The caller's session may not bind the factor now.
    #[error(transparent)]
    Enrollment(#[from] EnrollmentError),
    /// The keyed operation's record refused or failed.
    #[error(transparent)]
    Operation(#[from] OperationError),
    /// The sign-in the factor completes, its counters or kept state.
    #[error(transparent)]
    SignIn(#[from] SignInError),
    /// A dependency cannot answer now; the client retries.
    #[error("{what} unavailable: {cause}")]
    Unavailable { what: &'static str, cause: String },
    #[error("store: {0}")]
    Store(#[from] SidError),
    /// A failure of this installation; its cause is in the log.
    #[error("internal error")]
    Internal,
}

impl From<FieldError> for SecondFactorError {
    fn from(FieldError { field, reason }: FieldError) -> Self {
        Self::InvalidField { field, reason }
    }
}

impl From<SecondFactorError> for Effect<SecondFactorError> {
    fn from(e: SecondFactorError) -> Self {
        Self::Refused(e)
    }
}

impl From<CommandError<SecondFactorError>> for SecondFactorError {
    fn from(e: CommandError<SecondFactorError>) -> Self {
        e.refusal()
    }
}

fn internal(operation: &'static str, cause: impl std::fmt::Display) -> SecondFactorError {
    tracing::error!(operation, error = %cause, "internal failure");
    SecondFactorError::Internal
}

impl From<FactorError> for SecondFactorError {
    fn from(e: FactorError) -> Self {
        match e {
            FactorError::InvalidField { field, reason } => Self::InvalidField { field, reason },
            FactorError::AlreadyEnrolled => Self::AlreadyEnrolled,
            FactorError::NotEnrolled(what) => Self::NotEnrolled(what),
            FactorError::Expired(what) => Self::Expired(what),
            FactorError::AuthenticationFailed => Self::AuthenticationFailed,
            FactorError::CredentialNotFound(id) => Self::CredentialNotFound(id),
            FactorError::LastSignInMethod(id) => {
                Self::Identity(crate::identity::IdentityError::LastPrimary(id))
            }
            FactorError::Unavailable { what, cause } => Self::Unavailable { what, cause },
            FactorError::RecoveryCodesIssued(id) => Self::RecoveryCodesIssued(id),
            FactorError::Operation(e) => Self::Operation(e),
            FactorError::State(e) => Self::SignIn(SignInError::from(e)),
            FactorError::Store(e) => Self::Store(e),
            e @ (FactorError::Sealed(_) | FactorError::Corrupt(_)) => {
                internal("a second-factor credential", e)
            }
        }
    }
}

/// A shared second-factor step inside a keyed command's effect: a store
/// failure stays the store's, for the command to resolve against a
/// concurrent attempt.
fn factor_effect(e: FactorError) -> Effect<SecondFactorError> {
    match e {
        FactorError::Store(e) => Effect::Store(e),
        FactorError::Operation(e) => Effect::Operation(e),
        e => Effect::Refused(e.into()),
    }
}

/// A TOTP code is exactly six ASCII digits; anything else is a malformed
/// request, not a wrong code.
fn require_totp_code_format(code: &str) -> Result<(), SecondFactorError> {
    Ok(sid_authn::second_factor::require_totp_code_format(code)?)
}

/// The store of `sign_in`'s accounts' credentials.
fn credentials(sign_in: &SignIn) -> &dyn CredentialStore<Owner = ProfileId> {
    sign_in.storage().as_ref()
}

/// The namespace of committed step-ups, whose results are their rotated
/// tokens sealed for a lost response.
const STEP_UP_NAMESPACE: &str = "step-up";

/// The method a committed step-up records.
const STEP_UP_METHOD: &str = "complete_step_up";

/// The key of the step-up the token `claims` stand for: the token it
/// rotates, which stops once it commits.
fn step_up_completion_key(
    claims: &sid_authn::jwt::AccessTokenClaims,
) -> Result<sid_core::models::OperationKey, SecondFactorError> {
    sid_core::models::OperationKey::parse(&format!("step-up:{}", claims.jti))
        .map_err(|e| internal("name a step-up", e))
}

/// A spend whose credential changed before its commit lost to a concurrent
/// one: nothing was spent, and the client retries.
fn spent_concurrently(e: SecondFactorError) -> SecondFactorError {
    match e {
        SecondFactorError::Store(SidError::Fenced(_)) => SecondFactorError::ChangedConcurrently,
        other => other,
    }
}

/// The installation session a verified token stands for.
fn token_session(verified: &Verified) -> Result<SessionId, SecondFactorError> {
    SessionId::parse(&verified.claims.sid)
        .map_err(|e| internal("read session id of a verified token", e))
}

/// Who binds a second factor: an interactive session, or a sign-in's pending
/// context owing its first.
pub enum Enroller {
    Session(Caller),
    SignIn(Box<Session>),
}

impl Enroller {
    pub fn profile_id(&self) -> ProfileId {
        match self {
            Self::Session(caller) => caller.profile_id,
            Self::SignIn(pending) => pending.profile_id,
        }
    }
}

/// Who verifies a second factor.
pub enum FactorCaller {
    /// A sign-in's pending context, completed into its session for `client`.
    Pending(Session, CeremonyClient),
    /// A pending context its client proves that is no longer live: it may
    /// only receive again the sign-in its completion committed.
    Completed(CompletedContext),
    /// An installation session stepping up.
    StepUp(Session),
}

/// Whose session a step-up elevates.
pub enum StepUpCaller<'a> {
    /// An installation session, by its verified access token.
    Token(&'a Verified),
    /// The sign-in page's live browser session, as its cookie with its CSRF
    /// token resolved it; boxed so the token caller's handle is not padded to
    /// a whole session.
    Browser(Box<Session>),
}

/// A completed step-up: what its client is told, and the session's rotated
/// credential, delivered in the response metadata (the browser's cookie or
/// a native client's `authorization`), never the message.
pub struct StepUpCompleted {
    pub response: CompleteStepUpResponse,
    pub delivery: Delivery,
}

/// Whether a step-up by `method` can meet `unmet`: the level it reaches is
/// not below the one required, and every method the requirement names is
/// one it records (RFC 8176 `amr`). A passkey records its own key method
/// (`hwk` or `swk`), so a key method is met only when one of the enrolled
/// passkeys' `passkey_keys` is it. Its freshness is met by any, since a
/// step-up is a new authentication.
fn step_up_can_meet(method: StepUpMethod, unmet: &Unmet, passkey_keys: &[&str]) -> bool {
    // No step-up registers a passkey: an owed registration takes a full
    // sign-in, whose pending context registers it.
    if unmet.passkey_enrollment {
        return false;
    }
    let reaches = match method {
        // A user-verifying passkey reaches Elevated.
        StepUpMethod::Webauthn => AuthLevel::Elevated,
        StepUpMethod::Totp | StepUpMethod::RecoveryCode => AuthLevel::Standard,
        StepUpMethod::Unspecified => return false,
    };
    if unmet.acr.is_some_and(|required| required > reaches) {
        return false;
    }
    unmet.amr.iter().all(|required| match method {
        StepUpMethod::Totp => required == TOTP_AMR,
        StepUpMethod::RecoveryCode => required == RECOVERY_CODE_AMR,
        // The assertion is user-verified (the step-up requires it), so a
        // passkey always records `pop` and `mfa`.
        StepUpMethod::Webauthn => match required.as_str() {
            "pop" | "mfa" => true,
            key @ ("hwk" | "swk") => passkey_keys.contains(&key),
            _ => false,
        },
        StepUpMethod::Unspecified => false,
    })
}

/// Whether some passkey, whatever its key method, could meet `unmet`.
pub(crate) fn a_passkey_can_meet(unmet: &Unmet) -> bool {
    step_up_can_meet(StepUpMethod::Webauthn, unmet, &["hwk", "swk"])
}

/// Whether a step-up by `method` is admitted at a session's `decay`: every
/// method while fresh, a phishing-resistant passkey only at medium decay, and
/// none past it, when only a full sign-in renews the session.
pub(crate) fn decay_admits(decay: SessionDecayLevel, method: StepUpMethod) -> bool {
    match decay {
        SessionDecayLevel::Full | SessionDecayLevel::High => true,
        SessionDecayLevel::Medium => method == StepUpMethod::Webauthn,
        SessionDecayLevel::Low => false,
    }
}

/// The name a refusal gives the session's `decay`.
fn decay_name(decay: SessionDecayLevel) -> &'static str {
    match decay {
        SessionDecayLevel::Full => "full",
        SessionDecayLevel::High => "high",
        SessionDecayLevel::Medium => "medium",
        SessionDecayLevel::Low => "low",
    }
}

/// The key of the browser step-up at `issuer` that the page holding the CSRF
/// token `csrf` asked for. The cookie that asked no longer names the session
/// once the step-up commits, and the page may already hold the new one: the
/// step-up's token is what both kinds of retry still present. The record
/// answers only the cookie it replaced or the one its own commit installed.
fn browser_step_up_key(
    issuer: &str,
    csrf: &str,
) -> Result<sid_core::models::OperationKey, SecondFactorError> {
    sid_core::models::OperationKey::parse(&sid_authn::browser_session::BrowserCsrf::operation_key(
        "step-up", issuer, csrf,
    ))
    .map_err(|e| internal("name a browser step-up", e))
}

/// What a completed pending context receives again, through the shared
/// sign-in completion: its committed sign-in, or the context has ended.
async fn redelivered(
    sign_in: &SignIn,
    login_policy: &dyn LoginPolicySource,
    completed: &CompletedContext,
) -> Result<SignedIn, SecondFactorError> {
    sign_in
        .redeliver_second_factor(login_policy, completed)
        .await?
        .ok_or(SecondFactorError::SessionEnded)
}

/// A caller whose factor is judged now: a live pending context or an
/// installation session.
enum LiveCaller {
    Pending(Session, CeremonyClient),
    StepUp(Session),
}

impl LiveCaller {
    fn profile_id(&self) -> ProfileId {
        match self {
            Self::Pending(session, _) | Self::StepUp(session) => session.profile_id,
        }
    }
}

/// `caller` as it stands now: a pending context still live, read again
/// (a completed one, or one a host still holds after its completion
/// committed, is the context a retry of that completion proves), or the
/// session stepping up.
async fn live_caller(
    sign_in: &SignIn,
    caller: FactorCaller,
    native_key: Option<&str>,
) -> Result<Result<LiveCaller, CompletedContext>, SecondFactorError> {
    let (pending, client) = match caller {
        FactorCaller::Completed(completed) => return Ok(Err(completed)),
        FactorCaller::StepUp(session) => return Ok(Ok(LiveCaller::StepUp(session))),
        FactorCaller::Pending(pending, client) => (pending, client),
    };
    Ok(sign_in
        .live_pending(pending, client, native_key)
        .await?
        .map(|live| LiveCaller::Pending(live, client)))
}

/// A verified recovery code: the session it authenticated, the account's
/// unused codes and, for a completed sign-in, its delivery. Spent when it
/// recorded a step-up or completed a sign-in; a pending sign-in that still
/// owes a passkey registration after it has neither and keeps the code
/// unspent: `register_passkey` names that next step, and `session_id` is the
/// pending context.
pub struct RecoveryCodeVerified {
    pub session_id: SessionId,
    pub remaining: i32,
    pub signed_in: Option<SignedIn>,
    pub register_passkey: bool,
}

/// How long a started step-up may be finished.
const CEREMONY_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// The second factors of one installation, with the ceremonies started and
/// not yet finished.
pub struct SecondFactors {
    /// None on an installation without a relying party: a passkey then steps
    /// nothing up, an enrolled one included.
    webauthn: Option<Arc<WebAuthnServer>>,
    /// The issuer whose step-up deliveries are sealed to it.
    issuer: String,
    /// The ceremonies every authority shares: TOTP and recovery codes.
    ceremonies: FactorCeremonies<ProfileId>,
    /// The passkey ceremony of a pending step-up, keyed by session and
    /// step-up challenge: only a completion on the same session consumes it.
    step_ups: ChallengeStore<String>,
}

impl SecondFactors {
    pub fn new(
        webauthn: Option<Arc<WebAuthnServer>>,
        issuer: String,
        ceremonies: Arc<dyn sid_plugin::CeremonyStateStore>,
        keys: Arc<dyn sid_keys::KeyManager>,
    ) -> Self {
        Self {
            webauthn,
            step_ups: ChallengeStore::new(
                ceremonies.clone(),
                keys.clone(),
                "webauthn-step-up",
                CEREMONY_TTL,
            ),
            ceremonies: FactorCeremonies::new(issuer.clone(), "profile", ceremonies, keys),
            issuer,
        }
    }

    /// The relying party of the passkey step-ups, or the refusal of an
    /// installation that has none.
    fn relying_party(&self) -> Result<&WebAuthnServer, SignInError> {
        self.webauthn
            .as_deref()
            .ok_or(SignInError::PasskeysNotConfigured)
    }

    /// Accept `code` for `secret` once: a wrong code and a code already
    /// accepted on any path answer alike (RFC 6238 §5.2).
    async fn accept_totp(
        &self,
        profile_id: ProfileId,
        secret: &[u8],
        code: &str,
    ) -> Result<(), SecondFactorError> {
        Ok(self
            .ceremonies
            .accept_totp(profile_id, secret, code)
            .await?)
    }

    /// Refuse unless `enroller` may bind a new TOTP authenticator now, by
    /// whether a passkey counts as a second factor under the policy
    /// `login_policy` states, as the sign-in that offered the enrollment
    /// judged it.
    async fn totp_authority(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        enroller: &Enroller,
    ) -> Result<(), SecondFactorError> {
        let storage = sign_in.storage().as_ref();
        let passkey_satisfies_mfa = crate::sign_in::organization_requirements(login_policy)
            .await?
            .passkey_satisfies_mfa;
        match enroller {
            Enroller::Session(caller) => Ok(sid_authn::credential_enrollment::authorize(
                storage,
                caller,
                CredentialType::Totp,
                passkey_satisfies_mfa,
            )
            .await?),
            Enroller::SignIn(pending) => {
                // A password replaced since the first factor binds nothing.
                sign_in.first_factor_fence(pending).await?;
                Ok(sid_authn::credential_enrollment::authorize_sign_in(
                    storage,
                    pending,
                    passkey_satisfies_mfa,
                )
                .await?)
            }
        }
    }

    /// The profile's active TOTP credential and its seed. A seed stored
    /// under an older key version is written back re-sealed under the
    /// current one.
    async fn active_totp_seed(
        &self,
        sign_in: &SignIn,
        profile_id: ProfileId,
    ) -> Result<Option<(Credential, sid_authn::sealed_secret::Opened)>, SecondFactorError> {
        Ok(self
            .ceremonies
            .active_totp_seed(credentials(sign_in), sign_in.keys(), profile_id)
            .await?)
    }

    /// Record an authentication on the active session `id`: `authenticate`
    /// changes it and the result is stored with a compare-and-swap on the
    /// session's authentication, so an ended session is never recreated and
    /// a concurrent authentication is not undone. Returns the stored session.
    async fn authenticate_session(
        &self,
        sign_in: &SignIn,
        id: SessionId,
        ctx: MutationContext,
        authenticate: impl FnOnce(&mut sid_core::models::session::ActiveSession<'_>),
    ) -> Result<Session, SecondFactorError> {
        let (expected, session) = self.authenticated(sign_in, id, authenticate).await?;
        self.record_authentication(sign_in, &expected, session, ctx)
            .await
    }

    /// The active session `id` as `authenticate` changes it, with the
    /// authentication it was read with; nothing is stored.
    async fn authenticated(
        &self,
        sign_in: &SignIn,
        id: SessionId,
        authenticate: impl FnOnce(&mut sid_core::models::session::ActiveSession<'_>),
    ) -> Result<(sid_core::models::SessionAuthentication, Session), SecondFactorError> {
        let mut session = sign_in
            .storage()
            .get_session(id)
            .await?
            .ok_or(SecondFactorError::SessionEnded)?;
        let expected = session.authentication();
        if session.is_provisional {
            return Err(SecondFactorError::SessionProvisional(id));
        }
        let mut active = session.as_active().ok_or(SecondFactorError::SessionEnded)?;
        authenticate(&mut active);
        Ok((expected, session))
    }

    /// Store `session`'s authentication over `expected` with a
    /// compare-and-swap, committing `ctx` with it.
    async fn record_authentication(
        &self,
        sign_in: &SignIn,
        expected: &sid_core::models::SessionAuthentication,
        session: Session,
        ctx: MutationContext,
    ) -> Result<Session, SecondFactorError> {
        self.record_authentication_with(sign_in, expected, session, None, ctx)
            .await
    }

    /// As [`Self::record_authentication`], replacing the session's browser
    /// credential with `rotation` in the same write.
    async fn record_rotated_authentication(
        &self,
        sign_in: &SignIn,
        expected: &sid_core::models::SessionAuthentication,
        session: Session,
        rotation: &sid_core::models::BrowserRotation,
        ctx: MutationContext,
    ) -> Result<Session, SecondFactorError> {
        self.record_authentication_with(sign_in, expected, session, Some(rotation), ctx)
            .await
    }

    async fn record_authentication_with(
        &self,
        sign_in: &SignIn,
        expected: &sid_core::models::SessionAuthentication,
        session: Session,
        rotation: Option<&sid_core::models::BrowserRotation>,
        ctx: MutationContext,
    ) -> Result<Session, SecondFactorError> {
        let storage = sign_in.storage();
        if storage
            .record_session_authentication(
                session.id,
                expected,
                &session.authentication(),
                rotation,
                // A step-up is a step of signing in.
                ctx.for_purpose(sid_core::models::MutationPurpose::SignIn),
            )
            .await?
        {
            return Ok(session);
        }
        match storage.get_session(session.id).await? {
            Some(now) if !now.is_expired() => Err(SecondFactorError::ChangedConcurrently),
            _ => Err(SecondFactorError::SessionEnded),
        }
    }

    /// The spend of one recovery code of the profile's active set and how
    /// many remain after it. Nothing is spent here: the spend commits with
    /// the effect it pays for, as a compare-and-swap on the set as read, so
    /// concurrent uses spend a code once and only by an effect that
    /// committed; every stored hash is compared, in constant time.
    async fn recovery_spend(
        &self,
        sign_in: &SignIn,
        profile_id: ProfileId,
        code: &str,
    ) -> Result<(FactorSpend, i32), SecondFactorError> {
        Ok(self
            .ceremonies
            .recovery_spend(credentials(sign_in), profile_id, code)
            .await?)
    }

    /// Start enrolling a TOTP authenticator for `enroller`: a new seed and
    /// the parameters its codes are checked with. A new start replaces the
    /// caller's earlier pending one.
    pub async fn totp_enrollment_start(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        enroller: &Enroller,
    ) -> Result<TotpEnrollmentChallenge, SecondFactorError> {
        let profile_id = enroller.profile_id();
        self.totp_authority(sign_in, login_policy, enroller).await?;
        let storage = sign_in.storage();
        // The account name of the otpauth URI: email, else username.
        let profile = storage
            .get_profile(profile_id)
            .await?
            .ok_or(SecondFactorError::ProfileNotFound(profile_id))?;
        let primary_email = storage.get_primary_profile_email(profile.id).await?;
        let account_name = primary_email
            .as_ref()
            .map(|e| e.email.clone())
            .or_else(|| profile.username.clone())
            .unwrap_or_else(|| profile.id.to_string());
        Ok(self
            .ceremonies
            .totp_enrollment_start(credentials(sign_in), profile_id, account_name)
            .await?)
    }

    /// Finish the enrollment with a code from the new authenticator, spent
    /// like any accepted one: the seed is stored sealed and, when it is the
    /// account's first second factor, with recovery codes in one write.
    pub async fn totp_enrollment_finish(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        enroller: &Enroller,
        code: &str,
    ) -> Result<FinishTotpEnrollmentResponse, SecondFactorError> {
        let profile_id = enroller.profile_id();
        require_totp_code_format(code)?;
        // The account may have changed since the start. Checked before the
        // single-use enrollment is taken, so a refused caller leaves it for
        // the authorized one.
        self.totp_authority(sign_in, login_policy, enroller).await?;
        let secret = self.ceremonies.take_totp_enrollment(profile_id).await?;
        let enrolled = self
            .ceremonies
            .enroll_totp(
                credentials(sign_in),
                sign_in.keys(),
                profile_id,
                &secret,
                code,
            )
            .await?;
        Ok(FinishTotpEnrollmentResponse {
            credential_id: crate::wire::stored_id::<sid_ids::CredentialId, _>(
                enrolled.credential_id.0,
            )
            .map_err(|e| internal("stored identifier", e))?,
            recovery_codes: enrolled.recovery_codes,
        })
    }

    /// Verify a TOTP code for `caller`: a sign-in's pending context is
    /// completed into its session under the requirements `login_policy`
    /// states (with the refresh generation of `native_key` when a native
    /// client proved one); an installation session is stepped up and gets
    /// its elevated token. A code guess spends the account's sign-in budget,
    /// shared by every context and replica, and is counted against
    /// `client_ip` when wrong.
    pub async fn verify_totp(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        caller: FactorCaller,
        client_ip: Option<std::net::IpAddr>,
        native_key: Option<&str>,
        code: &str,
    ) -> Result<PendingOutcome, SecondFactorError> {
        require_totp_code_format(code)?;
        // A context whose completion committed receives that sign-in again,
        // and the code is not judged a second time.
        let caller = match live_caller(sign_in, caller, native_key).await? {
            Ok(live) => live,
            Err(completed) => {
                return redelivered(sign_in, login_policy, &completed)
                    .await
                    .map(PendingOutcome::SignedIn);
            }
        };
        // A context whose verified factor is kept owes only the passkey
        // registration: a repeat after a lost answer gets that step again,
        // and no code is judged (nor counted) a second time.
        if let LiveCaller::Pending(pending, _) = &caller
            && sign_in.may_register_passkey(login_policy, pending).await?
        {
            return Ok(PendingOutcome::RegisterPasskey);
        }
        // Verifying the code spends its TOTP step: a delivery this host cannot
        // make (a bearer step-up or a native completion without a token
        // signer) is refused before it. A session's step-up is the one
        // CompleteStepUp makes ([`Self::step_up_complete`]), which its host
        // calls with the session's verified token: none is made here.
        let (pending, client) = match caller {
            LiveCaller::StepUp(_) => {
                sign_in.jwt()?;
                return Err(internal(
                    "a session's TOTP step-up",
                    "made by the session's CompleteStepUp",
                ));
            }
            LiveCaller::Pending(pending, client) => {
                sign_in.serves(client)?;
                (pending, client)
            }
        };
        let profile_id = pending.profile_id;
        // The active TOTP credential only, its use recorded only while it is
        // still active; a wrong code counts against the sign-in budget. The
        // sign-in commits only while the authenticator is still held.
        let held = Self::judged_within_budget(sign_in, profile_id, client_ip, async {
            self.ceremonies
                .verify_totp(credentials(sign_in), sign_in.keys(), profile_id, code)
                .await
                .map_err(SecondFactorError::from)
        })
        .await?;
        let outcome = sign_in
            .complete_second_factor(
                login_policy,
                pending,
                TOTP_AMR,
                client,
                native_key,
                Some(held),
            )
            .await?;
        info!("TOTP verified in the sign-in of profile {}", profile_id);
        Ok(outcome)
    }

    /// Issue `caller` a new set of recovery codes in place of the old one.
    /// New codes step up to Standard, so issuing them is an enrollment. SID
    /// keeps only their hashes: a retry of a completed generation names the
    /// set it issued and issues no other.
    pub async fn generate_recovery_codes(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        caller: &Caller,
        operation: Option<OperationContext>,
        request: &GenerateRecoveryCodesRequest,
    ) -> Result<GenerateRecoveryCodesResponse, SecondFactorError> {
        let profile_id = caller.profile_id;
        let storage = sign_in.storage();
        sid_authn::credential_enrollment::authorize(
            storage.as_ref(),
            caller,
            CredentialType::Recovery,
            crate::sign_in::organization_requirements(login_policy)
                .await?
                .passkey_satisfies_mfa,
        )
        .await?;
        let operation = operation.ok_or(SecondFactorError::ContextRequired)?;
        let command = self
            .ceremonies
            .command::<sid_proto::keyed::authn::auth_service::GenerateRecoveryCodes>(
                profile_id, operation, request,
            );
        let codes = self
            .ceremonies
            .regenerate_recovery_codes(credentials(sign_in), &**storage, profile_id, command)
            .await?;
        Ok(GenerateRecoveryCodesResponse { codes })
    }

    /// Spend a recovery code for `caller`: a sign-in's pending context is
    /// completed into its session, as by a TOTP code, when the requirements
    /// `login_policy` states accept the code's method, checked before the
    /// code is spent (with the refresh generation of `native_key` when a
    /// native client proved one); an installation session has the method
    /// recorded (recovery grants it no elevation, so no new token). A wrong
    /// code completing a sign-in spends the account's sign-in budget.
    pub async fn verify_recovery_code(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        caller: FactorCaller,
        client_ip: Option<std::net::IpAddr>,
        native_key: Option<&str>,
        code: &str,
    ) -> Result<RecoveryCodeVerified, SecondFactorError> {
        if code.is_empty() {
            return Err(SecondFactorError::MissingField("code"));
        }
        let amr = RECOVERY_CODE_AMR;
        // A context whose completion committed receives that sign-in again;
        // the code presented is not judged and nothing more is spent.
        let caller = match live_caller(sign_in, caller, native_key).await? {
            Ok(live) => live,
            Err(completed) => {
                let signed_in = redelivered(sign_in, login_policy, &completed).await?;
                return Ok(RecoveryCodeVerified {
                    session_id: signed_in.session_id,
                    remaining: self.codes_left(sign_in, &signed_in).await?,
                    signed_in: Some(signed_in),
                    register_passkey: false,
                });
            }
        };
        let profile_id = caller.profile_id();
        let (pending, client) = match caller {
            LiveCaller::Pending(pending, client) => (pending, client),
            LiveCaller::StepUp(session) => {
                // A session's code spends the same sign-in budget as a
                // pending sign-in's.
                let (spend, remaining) = Self::judged_within_budget(
                    sign_in,
                    profile_id,
                    client_ip,
                    self.recovery_spend(sign_in, profile_id, code),
                )
                .await?;
                // The code is spent in the commit recording it on the session.
                self.authenticate_session(
                    sign_in,
                    session.id,
                    spend.into_context(
                        AuditEntry::user(
                            profile_id.to_string(),
                            "session.recovery_code_used",
                            session.id.to_string(),
                        )
                        .into(),
                    ),
                    |active| active.add_amr(amr),
                )
                .await
                .map_err(spent_concurrently)?;
                return Ok(RecoveryCodeVerified {
                    session_id: session.id,
                    remaining,
                    signed_in: None,
                    register_passkey: false,
                });
            }
        };
        // A context whose verified factor is kept owes only the passkey
        // registration: a repeat after a lost answer gets that step again,
        // and no code is judged or spent a second time.
        if sign_in.may_register_passkey(login_policy, &pending).await? {
            return Ok(RecoveryCodeVerified {
                session_id: pending.id,
                remaining: sid_authn::second_factor::codes_left(credentials(sign_in), profile_id)
                    .await?,
                signed_in: None,
                register_passkey: true,
            });
        }
        // The code is spent only in the commit that completes the sign-in:
        // a completion refused (the pending context ended, the policy or the
        // first factor changed) or lost to a concurrent one spends nothing.
        // The checks before it are every authority's, in one order; the
        // commit makes them again.
        let (spend, remaining) = sign_in
            .judge_single_use_code(
                login_policy,
                &pending,
                amr,
                client_ip,
                self.recovery_spend(sign_in, profile_id, code),
                |e| matches!(e, SecondFactorError::AuthenticationFailed),
            )
            .await??;
        let pending_id = pending.id;
        let signed_in = match sign_in
            .complete_second_factor(login_policy, pending, amr, client, native_key, Some(spend))
            .await?
        {
            PendingOutcome::SignedIn(signed_in) => signed_in,
            // The code is verified and kept, unspent, with the context: the
            // registration it still owes is the next step, and the code is
            // spent only by the commit that completes it. The codes left are
            // the store's, the code still among them.
            PendingOutcome::RegisterPasskey => {
                let remaining =
                    sid_authn::second_factor::codes_left(credentials(sign_in), profile_id).await?;
                info!(
                    "A recovery code was verified in the sign-in of profile {}; a passkey registration is owed",
                    profile_id
                );
                return Ok(RecoveryCodeVerified {
                    session_id: pending_id,
                    remaining,
                    signed_in: None,
                    register_passkey: true,
                });
            }
        };
        // A concurrent completion that committed first answers instead of
        // this one, and this code stays unspent: the count is the store's.
        let remaining = match self.codes_left(sign_in, &signed_in).await {
            Ok(left) => left,
            Err(_) => remaining,
        };
        info!(
            "A recovery code completed the sign-in of profile {} ({} remaining)",
            profile_id, remaining
        );
        Ok(RecoveryCodeVerified {
            session_id: signed_in.session_id,
            remaining,
            signed_in: Some(signed_in),
            register_passkey: false,
        })
    }

    /// How many recovery codes the account `signed_in` signed into has left.
    async fn codes_left(
        &self,
        sign_in: &SignIn,
        signed_in: &SignedIn,
    ) -> Result<i32, SecondFactorError> {
        let storage = sign_in.storage();
        let session = storage
            .get_session(signed_in.session_id)
            .await?
            .ok_or(SecondFactorError::SessionEnded)?;
        Ok(sid_authn::second_factor::codes_left(credentials(sign_in), session.profile_id).await?)
    }

    /// The session `caller` steps up: an installation session by its token,
    /// or the sign-in page's browser session as its cookie resolved.
    async fn step_up_session(
        &self,
        sign_in: &SignIn,
        caller: StepUpCaller<'_>,
    ) -> Result<Session, SecondFactorError> {
        match caller {
            StepUpCaller::Token(verified) => {
                // Step-up elevates the IdP session, never an application's.
                verified.require_installation()?;
                verified.caller.require_interactive()?;
                sign_in
                    .storage()
                    .get_session(token_session(verified)?)
                    .await?
                    .ok_or(SecondFactorError::SessionEnded)
            }
            StepUpCaller::Browser(session) => Ok(*session),
        }
    }

    /// The step-up methods `session`'s enrolled factors offer at its decay,
    /// restricted to those that can meet `unmet` when given, and that decay.
    /// Past medium decay only a full sign-in renews the session: the
    /// session itself still works for other calls, a state of it, not a
    /// failed authentication.
    async fn step_up_methods(
        &self,
        sign_in: &SignIn,
        session: &Session,
        unmet: Option<&Unmet>,
    ) -> Result<(Vec<i32>, SessionDecayLevel), SecondFactorError> {
        let decay = session.decay_level();
        if decay > SessionDecayLevel::Medium {
            return Err(SecondFactorError::SessionTooOld);
        }
        // Only credentials that may still authenticate offer a method.
        let enrolled: Vec<Credential> = sign_in
            .storage()
            .get_credentials_by_profile(session.profile_id, None)
            .await?
            .into_iter()
            .filter(|c| c.status.is_active())
            .filter(|c| c.credential_type != CredentialType::WebAuthn || self.webauthn.is_some())
            .collect();
        let has = |kind| enrolled.iter().any(|c| c.credential_type == kind);
        let allowed: Vec<StepUpMethod> = [
            (CredentialType::WebAuthn, StepUpMethod::Webauthn),
            (CredentialType::Totp, StepUpMethod::Totp),
            (CredentialType::Recovery, StepUpMethod::RecoveryCode),
        ]
        .into_iter()
        .filter(|(kind, method)| has(*kind) && decay_admits(decay, *method))
        .map(|(_, method)| method)
        .collect();
        // The key method each enrolled passkey records; read only when a
        // requirement must be met. A record that does not decode is corrupt.
        let passkey_keys = match unmet {
            Some(_) => enrolled
                .iter()
                .filter(|c| c.credential_type == CredentialType::WebAuthn)
                .map(|c| {
                    sid_authn::webauthn::passkey_info(c.data.expose())
                        .map(|info| info.key_amr)
                        .map_err(|e| internal("read an enrolled passkey", e))
                })
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        let allowed = allowed
            .into_iter()
            .filter(|method| {
                unmet.is_none_or(|unmet| step_up_can_meet(*method, unmet, &passkey_keys))
            })
            .map(|method| method as i32)
            .collect();
        Ok((allowed, decay))
    }

    /// The step-up a browser's live `session` may complete for a request
    /// whose requirements it does not meet (`unmet`): the methods that can
    /// meet them. `None` when none of its factors can, or the session is too
    /// old for a step-up: a full sign-in is needed.
    pub async fn step_up_offer(
        &self,
        sign_in: &SignIn,
        session: &Session,
        unmet: &Unmet,
    ) -> Result<Option<Vec<i32>>, SecondFactorError> {
        match self.step_up_methods(sign_in, session, Some(unmet)).await {
            Ok((allowed, _)) => Ok((!allowed.is_empty()).then_some(allowed)),
            Err(SecondFactorError::SessionTooOld) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The step-up methods the session `caller` names may use, by the
    /// session's decay; with `method` a passkey, also its challenge, kept
    /// for a completion on the same session.
    pub async fn step_up_request(
        &self,
        sign_in: &SignIn,
        caller: StepUpCaller<'_>,
        method: i32,
    ) -> Result<StepUpChallenge, SecondFactorError> {
        let requested = StepUpMethod::try_from(method).unwrap_or(StepUpMethod::Unspecified);
        let session = self.step_up_session(sign_in, caller).await?;
        let (allowed, decay) = self.step_up_methods(sign_in, &session, None).await?;
        let decay_level = decay_name(decay);
        let answer = |challenge_id, challenge, allowed_methods| StepUpChallenge {
            method,
            challenge_id,
            challenge,
            allowed_methods,
            decay_level: decay_level.to_string(),
        };
        match requested {
            StepUpMethod::Unspecified => {
                // A query of the methods; none means no step-up is possible.
                if allowed.is_empty() {
                    return Err(SecondFactorError::NotEnrolled(
                        "second factor usable for a step-up",
                    ));
                }
                Ok(StepUpChallenge {
                    method: StepUpMethod::Unspecified as i32,
                    ..answer(None, None, allowed)
                })
            }
            StepUpMethod::Totp | StepUpMethod::RecoveryCode => {
                if !allowed.contains(&(requested as i32)) {
                    return Err(SecondFactorError::MethodUnavailable(requested, decay_level));
                }
                // One phase: the client completes the step-up directly.
                Ok(answer(None, None, allowed))
            }
            StepUpMethod::Webauthn => {
                let relying_party = self.relying_party()?;
                let active =
                    crate::passkey::active(sign_in.storage().as_ref(), session.profile_id).await?;
                let passkeys: Vec<&Credential> = active.iter().collect();
                if passkeys.is_empty() {
                    return Err(SecondFactorError::NotEnrolled("passkey"));
                }
                let started = relying_party
                    .authentication_start(AssertionPurpose::StepUp, passkeys)
                    .await
                    .map_err(|e| internal("start passkey step-up", e))?;
                let challenge_id = sid_ids::StepUpChallengeId::generate();
                self.step_ups
                    .insert(
                        &step_up_key(&session.id.to_string(), &challenge_id.to_string()),
                        &started.state_key,
                    )
                    .await
                    .map_err(SignInError::from)?;
                Ok(answer(
                    Some(challenge_id.into()),
                    Some(step_up_challenge::Challenge::WebauthnOptions(
                        started.options,
                    )),
                    allowed,
                ))
            }
        }
    }

    /// Complete a step-up of the session `caller` names with the proof
    /// `request` carries: the elevation is stored together with the
    /// session's rotated credential, which the response delivers in its
    /// metadata; the credential this call came with gains nothing. The proof
    /// spends the account's sign-in budget, a wrong one counted against
    /// `client_ip`.
    pub async fn step_up_complete(
        &self,
        sign_in: &SignIn,
        caller: StepUpCaller<'_>,
        request: CompleteStepUpRequest,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<StepUpCompleted, SecondFactorError> {
        match caller {
            StepUpCaller::Token(verified) => {
                self.token_step_up(sign_in, verified, request, client_ip)
                    .await
            }
            StepUpCaller::Browser(session) => {
                self.browser_step_up(sign_in, *session, request, client_ip)
                    .await
            }
        }
    }

    /// `judging`, the verification of a second-factor proof of
    /// `profile_id`'s account, within the account's sign-in budget as every
    /// authority judges one ([`sid_authn::sign_in_security::judged_within_budget`]):
    /// only a wrong proof is counted.
    async fn judged_within_budget<T>(
        sign_in: &SignIn,
        profile_id: ProfileId,
        client_ip: Option<std::net::IpAddr>,
        judging: impl std::future::Future<Output = Result<T, SecondFactorError>>,
    ) -> Result<T, SecondFactorError> {
        sid_authn::sign_in_security::judged_within_budget(
            &crate::sign_in::Rules(sign_in),
            &profile_id,
            client_ip,
            judging,
            |e| matches!(e, SecondFactorError::AuthenticationFailed),
        )
        .await
        .map_err(crate::sign_in::SignInError::from)?
    }

    /// Complete the pending sign-in `pending` that continues by a step-up (a
    /// federated return of the account's own Profile, kept for one of the
    /// account's own factors, or a sign-in whose account holds the passkey
    /// its policy required) with the step-up proof `request` carries: the
    /// proof is judged as a step-up of that context, then the context
    /// completes as every pending sign-in does, under the requirements
    /// `login_policy` states now and while the assignment it resolved still
    /// holds, delivered to `client` (the refresh generation bound to
    /// `native_key` when a native client proved one).
    /// A proof spends the account's sign-in budget as every second factor of
    /// a pending sign-in does: a locked-out account completes nothing, and a
    /// wrong proof is counted against `client_ip`.
    pub async fn pending_step_up_complete(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        pending: Session,
        (client, native_key): (CeremonyClient, Option<&str>),
        request: CompleteStepUpRequest,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<StepUpCompleted, SecondFactorError> {
        // The registration a verified, kept proof leaves as the one next step
        // is named, never skipped.
        let register_next = || {
            SecondFactorError::StepUpRequired(Unmet {
                passkey_enrollment: true,
                ..Unmet::default()
            })
        };
        // A repeat after a lost answer gets that step again: no proof is
        // judged, counted or spent a second time.
        if sign_in.may_register_passkey(login_policy, &pending).await? {
            return Err(register_next());
        }
        let (amr_methods, level, spend) = Self::judged_within_budget(
            sign_in,
            pending.profile_id,
            client_ip,
            self.judge_step_up(sign_in, &pending.id.to_string(), &pending, request),
        )
        .await?;
        // Every method the proof records completes the context, at the level
        // it reaches: a passkey's key method with `pop` and `mfa`, a code's
        // own method.
        let factor = sid_authn::second_factor::pending::CompletingFactor {
            methods: amr_methods,
            level,
        };
        let signed_in = match sign_in
            .complete_second_factor(login_policy, pending, factor, client, native_key, spend)
            .await?
        {
            PendingOutcome::SignedIn(signed_in) => signed_in,
            PendingOutcome::RegisterPasskey => return Err(register_next()),
        };
        self.step_up_completed(sign_in, signed_in).await
    }

    /// A completed pending sign-in that `completed` names, delivered again
    /// after a lost response as [`Self::pending_step_up_complete`] answered.
    pub async fn pending_step_up_redeliver(
        &self,
        sign_in: &SignIn,
        login_policy: &dyn LoginPolicySource,
        completed: &CompletedContext,
    ) -> Result<StepUpCompleted, SecondFactorError> {
        let signed_in = redelivered(sign_in, login_policy, completed).await?;
        self.step_up_completed(sign_in, signed_in).await
    }

    /// The step-up answer for the session `signed_in` completed.
    async fn step_up_completed(
        &self,
        sign_in: &SignIn,
        signed_in: SignedIn,
    ) -> Result<StepUpCompleted, SecondFactorError> {
        let session = sign_in
            .storage()
            .get_session(signed_in.session_id)
            .await?
            .ok_or(SecondFactorError::SessionEnded)?;
        Ok(StepUpCompleted {
            response: CompleteStepUpResponse {
                acr: session
                    .assurance_at(jiff::Timestamp::now())
                    .acr_value()
                    .to_string(),
                amr: session.amr,
            },
            delivery: signed_in.delivery,
        })
    }

    /// Judge the step-up proof `request` carries for `session`, keyed
    /// `session_key` (its passkey challenges are that session's): the
    /// methods it adds, the level it reaches and the recovery code it
    /// spends with the commit that stores the elevation. The method must be
    /// one the session's decay admits, checked before any proof is judged or
    /// spent, as the challenge request checks it: a one-phase method needs
    /// no challenge, so the completion is where the rule holds.
    async fn judge_step_up(
        &self,
        sign_in: &SignIn,
        session_key: &str,
        session: &Session,
        request: CompleteStepUpRequest,
    ) -> Result<(Vec<&'static str>, AuthLevel, Option<FactorSpend>), SecondFactorError> {
        let method = StepUpMethod::try_from(request.method).unwrap_or(StepUpMethod::Unspecified);
        let decay = session.decay_level();
        if decay > SessionDecayLevel::Medium {
            return Err(SecondFactorError::SessionTooOld);
        }
        if method != StepUpMethod::Unspecified && !decay_admits(decay, method) {
            return Err(SecondFactorError::MethodUnavailable(
                method,
                decay_name(decay),
            ));
        }
        let profile_id = session.profile_id;
        let (amr_methods, target_level, spend) = match method {
            StepUpMethod::Totp => {
                let Some(complete_step_up_request::Proof::TotpCode(code)) = request.proof else {
                    return Err(SecondFactorError::MissingField("totp_code"));
                };
                require_totp_code_format(&code)?;
                let (totp, secret) = self
                    .active_totp_seed(sign_in, profile_id)
                    .await?
                    .ok_or(SecondFactorError::NotEnrolled("TOTP authenticator"))?;
                self.accept_totp(profile_id, &secret.secret, &code).await?;
                // The elevation commits only while the authenticator is held.
                let held = FactorSpend::still_held(CredentialFence {
                    id: totp.id,
                    data: totp.data,
                });
                (vec![TOTP_AMR], AuthLevel::Standard, held)
            }
            StepUpMethod::RecoveryCode => {
                let Some(complete_step_up_request::Proof::RecoveryCode(code)) = request.proof
                else {
                    return Err(SecondFactorError::MissingField("recovery_code"));
                };
                // The code is spent in the commit storing the elevation: an
                // elevation not stored spends nothing, and a spent code
                // never stays reusable.
                let spend = self.recovery_spend(sign_in, profile_id, &code).await?.0;
                (vec![RECOVERY_CODE_AMR], AuthLevel::Standard, spend)
            }
            StepUpMethod::Webauthn => {
                let relying_party = self.relying_party()?;
                let Some(complete_step_up_request::Proof::WebauthnAssertion(assertion)) =
                    request.proof
                else {
                    return Err(SecondFactorError::MissingField("webauthn_assertion"));
                };
                let credential = AssertionResponse::parse(&assertion).map_err(|_| {
                    SecondFactorError::InvalidField {
                        field: "webauthn_assertion",
                        reason: "not a WebAuthn assertion".to_string(),
                    }
                })?;
                // The step-up this session requested, and the assertion must
                // answer that step-up's own challenge.
                let expired = || SecondFactorError::Expired("passkey step-up");
                let challenge_id = wire_id(request.challenge_id.as_ref(), "challenge_id")?;
                let state_key = self
                    .step_ups
                    .take(&step_up_key(session_key, &challenge_id.to_string()))
                    .await
                    .map_err(SignInError::from)?
                    .ok_or_else(expired)?;
                if credential.state_key().ok() != Some(state_key) {
                    return Err(expired());
                }
                let storage = sign_in.storage();
                let passkeys = crate::passkey::active(storage.as_ref(), profile_id).await?;
                let asserted = relying_party
                    .authentication_finish(AssertionPurpose::StepUp, &credential, &passkeys)
                    .await
                    .map_err(|e| match e {
                        SidError::AuthenticationFailed(why) => {
                            warn!("WebAuthn step-up verification failed: {why}");
                            SecondFactorError::AuthenticationFailed
                        }
                        other => internal("finish passkey step-up", other),
                    })?;
                let (key_amr, fence) =
                    crate::passkey::record_use(storage.as_ref(), &passkeys, &asserted)
                        .await
                        .map_err(|e| match e {
                            crate::passkey::PasskeyError::Store(e) => SecondFactorError::Store(e),
                            _ => SecondFactorError::AuthenticationFailed,
                        })?;
                // A user-verifying passkey is phishing-resistant with two
                // factors (Elevated); possession alone is Standard.
                let target = if asserted.user_verified {
                    AuthLevel::Elevated
                } else {
                    AuthLevel::Standard
                };
                (
                    sid_authn::webauthn::passkey_amr(key_amr, asserted.user_verified),
                    target,
                    // The elevation commits only while the passkey is held
                    // as it asserted.
                    FactorSpend::still_held(fence),
                )
            }
            StepUpMethod::Unspecified => return Err(SecondFactorError::MissingField("method")),
        };
        Ok((amr_methods, target_level, Some(spend)))
    }

    /// A step-up of the installation session the token `verified` stands
    /// for: the session gets a rotated token, delivered as the response's
    /// `authorization`, and the token this call came with stops.
    async fn token_step_up(
        &self,
        sign_in: &SignIn,
        verified: &Verified,
        request: CompleteStepUpRequest,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<StepUpCompleted, SecondFactorError> {
        verified.require_installation()?;
        // The step-up rotates a bearer token: refused before any proof is
        // judged or spent on a host without a token signer.
        let jwt = sign_in.jwt()?;
        let claims = &verified.claims;
        let profile_id = verified.caller.profile_id;
        let session_id = token_session(verified)?;
        // A step-up of this token already committed: its rotated token is
        // delivered again and the proof is not judged a second time.
        if let Some(committed) = self.step_up_redeliver(sign_in, claims).await? {
            return Ok(committed);
        }
        let session = sign_in
            .storage()
            .get_session(session_id)
            .await?
            .ok_or(SecondFactorError::SessionEnded)?;
        let (amr_methods, target_level, spend) = Self::judged_within_budget(
            sign_in,
            profile_id,
            client_ip,
            self.judge_step_up(sign_in, &claims.sid, &session, request),
        )
        .await?;

        let (expected, elevated) = self
            .authenticated(sign_in, session_id, |active| {
                active.elevate(target_level);
                for method in &amr_methods {
                    active.add_amr(method);
                }
                // The step-up is an authentication now: it is what a later
                // sensitive operation counts as fresh.
                active.refresh_authentication();
            })
            .await?;
        // The rotated token exists before the elevation commits and is
        // sealed into that commit: the elevation, the factor's spend and
        // the answer to a lost response commit together, kept no longer
        // than the token they replace.
        let new_token = jwt
            .reissue_elevated_token(claims, &elevated)
            .map_err(|e| internal("reissue stepped-up token", e))?;
        // Kept while both the token it replaces and the replacement are
        // valid: a replacement past its own expiry is never delivered.
        let replacement_exp = jwt
            .validate_access_token(&new_token)
            .map_err(|e| internal("read the stepped-up token", e))?
            .exp;
        let token_expires_at = jiff::Timestamp::from_second(claims.exp.min(replacement_exp))
            .unwrap_or_else(|_| jiff::Timestamp::now());
        let (sealed, deadline) = sid_authn::sign_in_delivery::retain_bearer(
            sign_in.keys(),
            &self.step_up_context(claims),
            &elevated,
            sid_authn::sign_in_delivery::BearerCredential {
                token: &new_token.clone().into(),
                token_expires_at,
                refresh: None,
            },
            token_expires_at,
        )
        .await
        .map_err(|e| internal("seal the stepped-up token", e))?;
        let mut ctx = MutationContext::from(AuditEntry::user(
            profile_id.to_string(),
            "session.step_up",
            session_id.to_string(),
        ))
        .with_operation(
            sid_core::models::OperationCompletion::new(
                STEP_UP_NAMESPACE,
                step_up_completion_key(claims)?,
                STEP_UP_METHOD,
                claims.sid.as_bytes(),
                sealed,
            )
            .retained_until(deadline),
        );
        if let Some(spend) = spend {
            ctx = spend.into_context(ctx);
        }
        let session = match self
            .record_authentication(sign_in, &expected, elevated, ctx)
            .await
        {
            Ok(session) => session,
            // Another attempt of this step-up committed first: its token.
            Err(SecondFactorError::Store(SidError::OperationCompleted(_))) => {
                return self
                    .step_up_redeliver(sign_in, claims)
                    .await?
                    .ok_or(SecondFactorError::ChangedConcurrently);
            }
            Err(e) => return Err(spent_concurrently(e)),
        };
        let acr = session
            .assurance_at(jiff::Timestamp::now())
            .acr_value()
            .to_string();
        let amr = session.amr.clone();
        self.stop_token(sign_in, claims).await?;
        info!(
            profile = %profile_id,
            methods = ?amr_methods,
            acr = %acr,
            "Step-up completed via generic RPC"
        );
        Ok(StepUpCompleted {
            response: CompleteStepUpResponse { acr, amr },
            delivery: Delivery::bearer(new_token.into()),
        })
    }

    /// A step-up of the sign-in page's live browser `session` (its cookie
    /// and CSRF token checked): the elevation commits together with the
    /// session's new browser credential, which the response sets as the
    /// cookie, so the cookie that asked no longer names the session. A lost
    /// response is answered again to that same old cookie
    /// ([`Self::browser_step_up_redeliver`]).
    async fn browser_step_up(
        &self,
        sign_in: &SignIn,
        session: Session,
        request: CompleteStepUpRequest,
        client_ip: Option<std::net::IpAddr>,
    ) -> Result<StepUpCompleted, SecondFactorError> {
        let (Some(replaced), Some(csrf)) = (session.browser_secret_hash, session.browser_csrf)
        else {
            return Err(SecondFactorError::SessionEnded);
        };
        let profile_id = session.profile_id;
        let session_id = session.id;
        let (amr_methods, target_level, spend) = Self::judged_within_budget(
            sign_in,
            profile_id,
            client_ip,
            self.judge_step_up(sign_in, &session_id.to_string(), &session, request),
        )
        .await?;
        let (expected, mut elevated) = self
            .authenticated(sign_in, session_id, |active| {
                active.elevate(target_level);
                for method in &amr_methods {
                    active.add_amr(method);
                }
                // The step-up is an authentication now: it is what a later
                // sensitive operation counts as fresh.
                active.refresh_authentication();
            })
            .await?;
        // The cookie that asked must still be the session's: one replaced
        // meanwhile elevates nothing.
        if elevated.browser_secret_hash != Some(replaced) {
            return Err(SecondFactorError::ChangedConcurrently);
        }
        let credential =
            sid_authn::sign_in_delivery::BrowserCredential::bind(&mut elevated, sign_in.cookie());
        let rotation = sid_core::models::BrowserRotation {
            replaced,
            secret_hash: elevated
                .browser_secret_hash
                .ok_or_else(|| internal("rotate the browser credential", "no secret bound"))?,
            csrf: elevated
                .browser_csrf
                .ok_or_else(|| internal("rotate the browser credential", "no CSRF bound"))?,
        };
        // Kept for a lost response no longer than a ceremony lasts; sealing
        // bounds it by the session it names.
        let encoded = sid_authn::browser_session::BrowserCsrf::encode(&csrf);
        let (sealed, deadline) = credential
            .retain(
                sign_in.keys(),
                &self.browser_step_up_context(&encoded),
                &elevated,
                jiff::Timestamp::now() + CEREMONY_TTL,
            )
            .await
            .map_err(|e| internal("seal the stepped-up cookie", e))?;
        let mut ctx = MutationContext::from(AuditEntry::user(
            profile_id.to_string(),
            "session.step_up",
            session_id.to_string(),
        ))
        .with_operation(
            sid_core::models::OperationCompletion::new(
                STEP_UP_NAMESPACE,
                browser_step_up_key(&self.issuer, &encoded)?,
                STEP_UP_METHOD,
                replaced.as_bytes(),
                sealed,
            )
            .retained_until(deadline),
        );
        if let Some(spend) = spend {
            ctx = spend.into_context(ctx);
        }
        let stored = match self
            .record_rotated_authentication(sign_in, &expected, elevated, &rotation, ctx)
            .await
        {
            Ok(stored) => stored,
            // Another attempt of this step-up committed first: its cookie.
            Err(SecondFactorError::Store(SidError::OperationCompleted(_))) => {
                return self
                    .browser_step_up_redeliver(sign_in, &replaced, &encoded)
                    .await?
                    .ok_or(SecondFactorError::ChangedConcurrently);
            }
            Err(e) => return Err(spent_concurrently(e)),
        };
        let acr = stored
            .assurance_at(jiff::Timestamp::now())
            .acr_value()
            .to_string();
        info!(
            profile = %profile_id,
            methods = ?amr_methods,
            acr = %acr,
            "Browser session stepped up"
        );
        let amr = stored.amr.clone();
        Ok(StepUpCompleted {
            response: CompleteStepUpResponse { acr, amr },
            delivery: credential.signed_in(sign_in.cookie(), &stored).delivery,
        })
    }

    /// The browser step-up the cookie whose secret hashes to `replaced`
    /// asked for, already committed, answered again after a lost response:
    /// the same new cookie, only while the session still holds it, to the
    /// page that presents the CSRF token `csrf` it was given. `None` when no
    /// such step-up committed, it is no longer kept, or a later replacement
    /// superseded it.
    pub async fn browser_step_up_redeliver(
        &self,
        sign_in: &SignIn,
        replaced: &sid_core::models::BrowserSecretHash,
        csrf: &str,
    ) -> Result<Option<StepUpCompleted>, SecondFactorError> {
        let storage = sign_in.storage();
        let Some(record) = storage
            .get_operation_result(STEP_UP_NAMESPACE, &browser_step_up_key(&self.issuer, csrf)?)
            .await?
        else {
            return Ok(None);
        };
        // Only the cookie that asked receives the new one again.
        if !record.matches(STEP_UP_METHOD, replaced.as_bytes(), None) {
            return Err(SecondFactorError::AuthenticationFailed);
        }
        let delivery = sid_authn::sign_in_delivery::RetainedDelivery::open(
            sign_in.keys(),
            &self.browser_step_up_context(csrf),
            &record.completion.result,
        )
        .await
        .map_err(|e| internal("open the stepped-up cookie", e))?;
        let now = jiff::Timestamp::now();
        if delivery.deadline <= now {
            return Ok(None);
        }
        let Some(session) = storage
            .get_session(delivery.session_id)
            .await?
            .filter(|s| !s.is_expired())
        else {
            return Err(SecondFactorError::SessionEnded);
        };
        storage
            .get_profile(session.profile_id)
            .await?
            .filter(|p| p.status.can_authenticate())
            .ok_or(SecondFactorError::SessionEnded)?;
        let response = CompleteStepUpResponse {
            acr: session.assurance_at(now).acr_value().to_string(),
            amr: session.amr.clone(),
        };
        Ok(delivery
            .signed_in(sign_in.cookie(), &session)
            .map(|signed| StepUpCompleted {
                response,
                delivery: signed.delivery,
            }))
    }

    /// Whether `session`, a live session whose cookie a browser presents with
    /// the CSRF token `csrf` of a browser step-up, holds the cookie that
    /// step-up installed: its body was lost after the cookie arrived. Only
    /// that step-up's result may then be answered again, with no cookie set
    /// and no effect; any other session answers nothing.
    pub async fn installed_by_step_up(
        &self,
        sign_in: &SignIn,
        csrf: &str,
        session: &Session,
    ) -> Result<bool, SecondFactorError> {
        let Some(record) = sign_in
            .storage()
            .get_operation_result(STEP_UP_NAMESPACE, &browser_step_up_key(&self.issuer, csrf)?)
            .await?
        else {
            return Ok(false);
        };
        let delivery = sid_authn::sign_in_delivery::RetainedDelivery::open(
            sign_in.keys(),
            &self.browser_step_up_context(csrf),
            &record.completion.result,
        )
        .await
        .map_err(|e| internal("open the stepped-up cookie", e))?;
        Ok(delivery.deadline > jiff::Timestamp::now()
            && delivery.installed(sign_in.cookie(), session))
    }

    /// The sealing context of the browser step-up the page holding the CSRF
    /// token `csrf` asked for.
    fn browser_step_up_context(&self, csrf: &str) -> String {
        format!(
            "step-up-{}",
            sid_authn::browser_session::BrowserCsrf::operation_key("step-up", &self.issuer, csrf)
        )
    }

    /// Stop the token `claims` stand for, which a step-up replaced, for its
    /// remaining lifetime; repeating it changes nothing.
    async fn stop_token(
        &self,
        sign_in: &SignIn,
        claims: &sid_authn::jwt::AccessTokenClaims,
    ) -> Result<(), SecondFactorError> {
        // Both are Unix-second timestamps of this era: the difference cannot
        // overflow; a negative one is a token already expired.
        let remaining = u64::try_from(claims.exp - jiff::Timestamp::now().as_second()).unwrap_or(0);
        sign_in
            .revocation()
            .revoke_jti(
                claims.jti.clone(),
                std::time::Duration::from_secs(remaining),
            )
            .await
            .map_err(|e| SecondFactorError::Unavailable {
                what: "token revocation",
                cause: e.to_string(),
            })
    }

    /// The sealing context of the step-up the token `claims` stand for.
    fn step_up_context(&self, claims: &sid_authn::jwt::AccessTokenClaims) -> String {
        format!("step-up:{}:{}:{}", self.issuer, claims.sid, claims.jti)
    }

    /// The step-up the token `claims` stand for, already committed,
    /// answered again after a lost response: the same rotated token, with
    /// the session's assurance and methods as they stand now. `None` when
    /// no step-up of that token committed, or it is no longer kept. The
    /// token's own signature is all `claims` must have passed: the step-up
    /// stopped it, and its record is the only authority it carries here. A
    /// session ended or expired, or an account that can no longer sign in,
    /// receives nothing.
    pub async fn step_up_redeliver(
        &self,
        sign_in: &SignIn,
        claims: &sid_authn::jwt::AccessTokenClaims,
    ) -> Result<Option<StepUpCompleted>, SecondFactorError> {
        let storage = sign_in.storage();
        let Some(record) = storage
            .get_operation_result(STEP_UP_NAMESPACE, &step_up_completion_key(claims)?)
            .await?
        else {
            return Ok(None);
        };
        if !record.matches(STEP_UP_METHOD, claims.sid.as_bytes(), None) {
            return Err(SecondFactorError::AuthenticationFailed);
        }
        let delivery = sid_authn::sign_in_delivery::RetainedDelivery::open(
            sign_in.keys(),
            &self.step_up_context(claims),
            &record.completion.result,
        )
        .await
        .map_err(|e| internal("open the stepped-up token", e))?;
        let now = jiff::Timestamp::now();
        if delivery.deadline <= now {
            return Ok(None);
        }
        let session = storage
            .get_session(delivery.session_id)
            .await?
            .filter(|s| !s.is_expired() && s.id.to_string() == claims.sid)
            .ok_or(SecondFactorError::SessionEnded)?;
        storage
            .get_profile(session.profile_id)
            .await?
            .filter(|p| p.status.can_authenticate())
            .ok_or(SecondFactorError::SessionEnded)?;
        let token = delivery
            .into_bearer_token()
            .ok_or_else(|| internal("open the stepped-up token", "not a bearer delivery"))?;
        // A later step-up of the rotated token replaced and stopped it: that
        // token is no longer deliverable, and handing it out would replace
        // the client's current one with a revoked credential.
        let rotated = sign_in
            .jwt()?
            .validate_access_token(secrecy::ExposeSecret::expose_secret(&token))
            .map_err(|e| internal("read the stepped-up token", e))?;
        let replaced = sign_in
            .revocation()
            .is_revoked(&rotated.jti, &rotated.sid)
            .await
            .map_err(|e| SecondFactorError::Unavailable {
                what: "token revocation",
                cause: e.to_string(),
            })?;
        if replaced {
            return Ok(None);
        }
        // The stopped token stops before the step-up is reported: a first
        // attempt that committed but failed to revoke it, or ended before,
        // has it revoked here.
        self.stop_token(sign_in, claims).await?;
        Ok(Some(StepUpCompleted {
            response: CompleteStepUpResponse {
                acr: session.assurance_at(now).acr_value().to_string(),
                amr: session.amr.clone(),
            },
            delivery: Delivery::bearer(token),
        }))
    }

    /// Remove one of the caller's second factors (TOTP, passkey, recovery
    /// codes) from an elevated session: revoked, not deleted, and a passkey
    /// that is the account's last way to sign in stays. A retry of a
    /// completed removal answers as it did and owes no second event.
    pub async fn delete(
        &self,
        sign_in: &SignIn,
        verified: &Verified,
        operation: Option<OperationContext>,
        request: DeleteMfaCredentialRequest,
    ) -> Result<DeleteMfaCredentialResponse, SecondFactorError> {
        let acr = &verified.claims.acr;
        if !acr.contains("elevated") && !acr.contains("critical") {
            return Err(SecondFactorError::StepUpRequired(Unmet {
                acr: Some(AuthLevel::Elevated),
                ..Default::default()
            }));
        }
        let operation = operation.ok_or(SecondFactorError::ContextRequired)?;
        let profile_id = verified.caller.profile_id;
        let credential_id =
            CredentialId(wire_id(request.credential_id.as_ref(), "credential_id")?.into_uuid());
        let credentials = credentials(sign_in);
        let command = self
            .ceremonies
            .command::<sid_proto::keyed::authn::auth_service::DeleteMfaCredential>(
                profile_id, operation, &request,
            );
        Ok(command
            .execute::<_, SecondFactorError, _, _>(sign_in.storage().as_ref(), || async {
                let kind = sid_authn::second_factor::removable_factor(
                    credentials,
                    profile_id,
                    credential_id,
                )
                .await
                .map_err(factor_effect)?;
                self.ceremonies
                    .remove_factor(credentials, profile_id, credential_id, kind, |response| {
                        command.completion(prost::Message::encode_to_vec(response))
                    })
                    .await
                    .map_err(factor_effect)
            })
            .await?)
    }
}

/// The kept passkey ceremony of a step-up: bound to the session that
/// requested it, so a completion on another session cannot consume it.
fn step_up_key(session_id: &str, challenge_id: &str) -> String {
    format!("step-up:{session_id}:{challenge_id}")
}

#[cfg(test)]
mod tests;
