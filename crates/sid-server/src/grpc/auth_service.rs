// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC AuthService implementation.
//!
//! Wraps the same OPAQUE, WebAuthn, OAuth2, and JWT services used by
//! the REST handlers.

use crate::feature_flags::FeatureFlagService;
use sid::action_pages::PageError;
use sid::sign_in::{AttemptContext, FirstFactorSignedIn};
use sid_authn::anomaly::AnomalyDetector;
use sid_authn::geoip::GeoIpChain;
use sid_authn::ip_intelligence::IpIntelligenceAggregator;
use sid_authn::jwt::{JwtService, TokenVerifier};
use sid_authn::magic_link::MagicLinkService;
use sid_authn::oauth2::{OAuth2Server, TokenError};
use sid_authn::opaque::OpaqueRouter;
use sid_authn::opaque_zkpp::ZkppOpaqueServer;
use sid_authn::otp::OtpService;
use sid_authn::revocation_cache::RevocationCache;
use sid_authn::revocation_cascade::RevocationCascadeService;
use sid_authn::sign_in_delivery::CeremonyClient;
use sid_authn::webauthn::WebAuthnServer;
use sid_core::models::OidcIssuer;
use sid_core::models::PagePurpose;
use sid_core::models::SessionId;
use sid_core::models::principal::PrincipalType;
use sid_core::models::security_policy::SecurityPolicy;
use sid_infra::authn::ceremony::Respond;
use sid_infra::authn::operation::context;
use sid_infra::authn::password_operation::{ClientListener, PasswordHistoryEvaluatorImpl};
use sid_infra::grpc_error::{ApiError, ErrorReason, IntoStatus, OrStatus};
use sid_infra::oauth_http::{
    client_refused, dpop_refusal, missing_parameter, target_refused, token_error, token_refusal,
};
use sid_plugin::cache::CacheBackend;
use sid_plugin::storage::StorageBackend;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use std::sync::Arc;
use tonic::{Request, Response, Status};
use tracing::instrument;

use super::native_session::NativeProof;
use sid_authn::native_session::{PROOF_METADATA, REFRESH_METADATA};
use sid_infra::grpc_error::refuse::{
    changed_concurrently, dependency_unavailable, internal, invalid_field, missing_field,
    not_configured, not_found, not_in_this_build, storage_failure,
};

mod authorize;
mod end_session;
mod refusal;
mod sign_in_security;
pub(crate) use authorize::{BrowserAuthorization, PendingAuthorization, REQUEST_URI_PREFIX};
use authorize::{SelectedApplication, authorization_refusal};
pub(crate) use end_session::{EndSession, LogoutRequest};
use refusal::{
    authentication_failed, ceremony_expired, credential_not_found, mfa_not_enrolled,
    recovery_codes_issued, registration_restricted, session_ended, session_provisional,
    step_up_required, totp_already_enrolled,
};
use sid::second_factor::{Enroller, FactorCaller, PendingOutcome};
use sid_infra::authn::access::SignInStepCall;

/// The answer to a verified factor whose sign-in still owes a passkey
/// registration: verified, no session yet, and the registration as the one
/// next step under the same pending sign-in.
fn register_passkey_next(remaining_codes: Option<i32>) -> MfaVerifyResponse {
    MfaVerifyResponse {
        verified: true,
        session_id: None,
        expires_in: None,
        redirect_to: None,
        remaining_codes,
        enrollable_factors: vec![StepUpMethod::Webauthn as i32],
    }
}
use sid_authn::second_factor::pending::CompletedContext;

/// What a second-factor verification presents: who verifies the factor,
/// or the browser's own session a completion already installed.
enum FactorRequest {
    Caller(FactorCaller),
    SignedIn(sid_core::models::Session),
}

/// The application a sign-in page's `continuation` continues: the one
/// `client_id` of an authorization request, none for a page of the host or
/// the console.
fn authorization_client(continuation: &str) -> Option<String> {
    if !sid::oauth::authorization::is_authorization_request(continuation) {
        return None;
    }
    let url = url::Url::parse(continuation).ok()?;
    crate::grpc::federated_entry_service::client_of(&url)
}

/// What the sign-in page's cookie names at a context read.
enum PageSession {
    /// A live session, whose step-up the context may offer.
    Live(sid_core::models::Session),
    /// A pending admitted sign-in, which the context may offer to complete.
    Pending(sid_core::models::Session),
}

/// What the sign-in page's cookie presents to a browser step-up.
enum BrowserStepUp {
    /// Its live session, the CSRF token matched.
    Live(Box<sid_core::models::Session>),
    /// Its pending admitted sign-in (an own Profile's federated return kept
    /// for one of the account's factors), the CSRF token matched: the
    /// step-up completes it.
    Pending(Box<sid_core::models::Session>),
    /// A cookie no session holds any more, with the CSRF token it was given:
    /// the context of a step-up, or of a pending sign-in's completion, that
    /// committed.
    Completed {
        secret: sid_core::models::BrowserSecretHash,
        csrf: String,
    },
    /// The session a pending sign-in's completion installed before its
    /// response body was lost, presented with that operation's CSRF token
    /// and confirmed by its result: only that result is answered again,
    /// with no cookie set and no effect.
    Installed(Box<sid_core::models::Session>),
}
use sign_in_security::sign_in_refusal;

/// The client's User-Agent, as every authority reads it.
fn extract_user_agent(metadata: &tonic::metadata::MetadataMap) -> Option<String> {
    sid_infra::authn::caller::user_agent(metadata).map(str::to_owned)
}

/// The CAPTCHA pass a sign-in retry carries, as every authority reads it.
fn extract_captcha_pass(metadata: &tonic::metadata::MetadataMap) -> Option<String> {
    sid_infra::authn::caller::captcha_pass(metadata).map(str::to_owned)
}

/// `ALREADY_EXISTS` with the error-model reason for the identifier kind.
fn already_registered(principal_type: PrincipalType) -> tonic::Status {
    let reason = match principal_type {
        PrincipalType::Email => ErrorReason::EmailAlreadyRegistered,
        PrincipalType::Username => ErrorReason::UsernameAlreadyTaken,
        PrincipalType::Phone => ErrorReason::PhoneAlreadyRegistered,
        PrincipalType::FaceEmbedding | PrincipalType::NfcTag | PrincipalType::FederatedSubject => {
            ErrorReason::PrincipalAlreadyHeld
        }
    };
    ApiError::new(reason, "identifier is already registered")
        .with_resource("Principal", principal_type.as_str())
        .into()
}

/// INVALID_STATE: `method` cannot step up a session at `decay` (an older
/// session takes only phishing-resistant methods).
fn step_up_method_unavailable(method: StepUpMethod, decay: &str) -> Status {
    ApiError::new(
        ErrorReason::InvalidState,
        format!(
            "{} cannot step up a session this old: phishing-resistant methods only",
            method.as_str_name()
        ),
    )
    .with_precondition("SESSION_DECAY", decay, "phishing-resistant methods only")
    .into()
}

use super::convert::wire_id;

/// The refusal of an email code request. The limit counts requests per
/// address, known or not, so it tells nothing about an account.
pub(crate) fn otp_refusal(e: sid_authn::otp::OtpError) -> Status {
    match e {
        sid_authn::otp::OtpError::RateLimited { wait_seconds } => ApiError::new(
            ErrorReason::RateLimitExceeded,
            "too many codes were requested for this address",
        )
        .with_quota_violation("email_codes", "codes requested per address")
        .with_retry_after(std::time::Duration::from_secs(wait_seconds))
        .into(),
        e @ (sid_authn::otp::OtpError::Internal(_) | sid_authn::otp::OtpError::Sealed(_)) => {
            internal("request email code", e)
        }
        sid_authn::otp::OtpError::Store(e) => storage_failure(e),
    }
}

/// The answer to a refused or failed self-registration.
fn registration_refusal(e: sid::registration::RegistrationError) -> Status {
    use sid::registration::RegistrationError as E;
    match e {
        E::NotEnabled => not_configured("registration"),
        E::Restricted(requirement) => registration_restricted(requirement),
        E::AlreadyRegistered(principal_type) => already_registered(principal_type),
        E::InvalidIdentifier(detail) => invalid_field("identifier", detail),
        E::Identity(e) => super::identity_service::refusal(e),
        E::Operation(e) => e.into_status(),
        E::ContextEnded => ceremony_expired("registration"),
        E::FactorEnrolled => ApiError::new(
            ErrorReason::InvalidState,
            "the account already has a sign-in factor",
        )
        .into(),
        E::Store(e) => storage_failure(e),
        E::Internal => ApiError::internal().into(),
    }
}

/// The answer to a refused or failed step of an assigned account's first
/// factor. An ended context is the holder's cue to open the administration
/// again, not an ordinary registration.
fn first_factor_refusal(e: sid::first_factor::FirstFactorError) -> Status {
    use sid::first_factor::FirstFactorError as E;
    match e {
        E::ContextEnded => ceremony_expired("enrollment"),
        E::NotAuthorized => ApiError::new(
            ErrorReason::InvalidState,
            "the enrollment is not confirmed; open the administration again",
        )
        .into(),
        E::CsrfInvalid => ApiError::new(
            ErrorReason::CsrfTokenInvalid,
            "the enrollment's CSRF token is missing or wrong",
        )
        .into(),
        E::Registration(e) => registration_refusal(e),
        E::Internal => ApiError::internal().into(),
    }
}

/// The status a passwordless registration step answers a refusal with.
fn email_registration_refusal(e: sid::email_registration::EmailRegistrationError) -> Status {
    use sid::email_registration::EmailRegistrationError as E;
    match e {
        E::InvalidField { field, reason } => invalid_field(field, reason),
        E::Registration(e) => registration_refusal(e),
        E::Code(e) => otp_refusal(e),
        E::CodeSessionExpired => ceremony_expired("email code"),
        E::CodeExpired => ApiError::new(
            ErrorReason::TokenExpired,
            "the code has expired; request a new one",
        )
        .into(),
        E::TooManyCodes => ApiError::new(
            ErrorReason::QuotaExceeded,
            "too many wrong codes; start the registration again",
        )
        .with_quota_violation("email_code_attempts", "attempts per code")
        .into(),
        E::WrongCode => authentication_failed(),
        E::ContextEnded => ceremony_expired("registration"),
        E::CsrfInvalid => ApiError::new(
            ErrorReason::CsrfTokenInvalid,
            "the registration's CSRF token is missing or wrong",
        )
        .into(),
        E::FinishInProgress => ApiError::new(
            ErrorReason::ConcurrentModification,
            "the registration is being finished; retry for its result",
        )
        .with_retry_after(std::time::Duration::from_secs(1))
        .into(),
        E::Passkey(e) => passkey_refusal(e),
        E::Store(e) => storage_failure(e),
        E::Internal => ApiError::internal().into(),
    }
}

/// The answer to a refused or failed device authorization decision.
fn device_approval_refusal(e: sid::oauth::device_approval::DeviceApprovalError) -> Status {
    use sid::oauth::device_approval::DeviceApprovalError as E;
    match e {
        E::NotCurrent => invalid_field("user_code", "not a current device code"),
        E::SessionEnded => session_ended(),
        E::StepUp(unmet) => step_up_required(&unmet).into(),
        E::ClaimMissing(missing) => {
            ApiError::new(ErrorReason::InsufficientPermissions, missing.to_string()).into()
        }
        E::AlreadyDecided => ApiError::new(
            ErrorReason::InvalidState,
            "the device authorization is already decided",
        )
        .with_precondition("DEVICE_AUTHORIZATION_STATE", "user_code", "decided")
        .into(),
        E::Caller(e) => e.into_status(),
        E::OAuth(e) => oauth_refusal(e),
        E::Store(e) => storage_failure(e),
        E::Internal => ApiError::internal().into(),
    }
}

/// The answer to a refused or failed mailbox sign-in step.
fn email_sign_in_refusal(e: sid::email_sign_in::EmailSignInError) -> Status {
    use sid::email_sign_in::EmailSignInError as E;
    match e {
        E::InvalidField { field, reason } => invalid_field(field, reason),
        E::Code(e) => otp_refusal(e),
        E::CodeSessionExpired => ceremony_expired("email code"),
        E::CodeExpired => ApiError::new(
            ErrorReason::TokenExpired,
            "the code has expired; request a new one",
        )
        .into(),
        E::TooManyCodes => ApiError::new(
            ErrorReason::QuotaExceeded,
            "too many wrong codes; request a new one",
        )
        .with_quota_violation("email_code_attempts", "attempts per code")
        .into(),
        E::LinkExpired => ApiError::new(
            ErrorReason::TokenExpired,
            "the link has expired; request a new one",
        )
        .into(),
        E::LinkUsed => ApiError::new(
            ErrorReason::TokenInvalid,
            "the link was already used; request a new one",
        )
        .into(),
        E::AuthenticationFailed => authentication_failed(),
        E::SignIn(e) => sign_in_refusal(e),
        E::Store(e) => storage_failure(e),
        E::Internal => ApiError::internal().into(),
    }
}

/// The answer to a refused or failed second-factor step.
fn second_factor_refusal(e: sid::second_factor::SecondFactorError) -> Status {
    use sid::second_factor::SecondFactorError as E;
    match e {
        E::InvalidField { field, reason } => invalid_field(field, reason),
        E::MissingField(field) => missing_field(field),
        E::AlreadyEnrolled => totp_already_enrolled(),
        E::NotEnrolled(what) => mfa_not_enrolled(what),
        E::ProfileNotFound(id) => {
            not_found(ErrorReason::ProfileNotFound, "Profile", id.to_string())
        }
        E::Expired(ceremony) => ceremony_expired(ceremony),
        E::AuthenticationFailed => authentication_failed(),
        E::SessionEnded => session_ended(),
        E::SessionProvisional(id) => session_provisional(id),
        E::ChangedConcurrently => changed_concurrently(),
        E::SessionTooOld => ApiError::new(
            ErrorReason::InvalidState,
            "the session is too old for a step-up: full re-authentication required",
        )
        .with_precondition("SESSION_DECAY", "low", "sign in again")
        .into(),
        E::MethodUnavailable(method, decay) => step_up_method_unavailable(method, decay),
        E::StepUpRequired(unmet) => step_up_required(&unmet).into(),
        E::RecoveryCodesIssued(recorded) => recovery_codes_issued(&recorded),
        E::CredentialNotFound(id) => credential_not_found(id),
        E::Identity(e) => super::identity_service::refusal(e),
        E::Caller(e) => e.into_status(),
        E::Enrollment(e) => e.into_status(),
        E::Operation(e) => e.into_status(),
        E::SignIn(e) => sign_in_refusal(e),
        E::Unavailable { what, cause } => dependency_unavailable(what, cause),
        E::Store(e) => storage_failure(e),
        E::Internal | E::ContextRequired => ApiError::internal().into(),
    }
}

/// A request's operation context for an operation that requires it only
/// after its other checks: the context, or the refusal of its absence.
fn deferred_context<T>(
    request: &Request<T>,
) -> (Option<sid_core::models::OperationContext>, Option<Status>) {
    match context(request) {
        Ok(context) => (Some(context), None),
        Err(refused) => (None, Some(refused)),
    }
}

/// The answer of a second-factor operation that deferred its context: the
/// context's own refusal where the operation required it.
#[allow(clippy::result_large_err)]
fn deferred_second_factor<T>(
    result: Result<T, sid::second_factor::SecondFactorError>,
    refused: Option<Status>,
) -> Result<Response<T>, Status> {
    result.map(Response::new).map_err(|e| match (e, refused) {
        (sid::second_factor::SecondFactorError::ContextRequired, Some(refused)) => refused,
        (e, _) => second_factor_refusal(e),
    })
}

/// The answer to a refused or failed passkey ceremony.
fn passkey_refusal(e: sid::passkey::PasskeyError) -> Status {
    use sid::passkey::PasskeyError as E;
    match e {
        E::InvalidField { field, reason } => invalid_field(field, reason),
        E::ProfileNotFound(id) => {
            not_found(ErrorReason::ProfileNotFound, "Profile", id.to_string())
        }
        E::Expired(ceremony) => ceremony_expired(ceremony),
        E::AuthenticationFailed => authentication_failed(),
        E::Enrollment(e) => e.into_status(),
        // The pending sign-in owes another factor first, or nothing more: a
        // registration is not its next step.
        E::RegistrationNotOwed => ApiError::new(
            ErrorReason::InvalidState,
            "the sign-in does not owe a passkey registration now",
        )
        .into(),
        E::SignIn(e) => sign_in_refusal(e),
        E::Store(e) => storage_failure(e),
        E::Internal => ApiError::internal().into(),
    }
}

/// The answer where no page can be chosen for an operation.
pub(crate) fn page_refusal(e: PageError) -> Status {
    match e {
        PageError::NotRegistered(purpose) => not_configured(purpose.name()),
        PageError::InvalidSelection { field, reason } => invalid_field(field, reason),
        PageError::ApplicationNotFound(id) => not_found(
            ErrorReason::ApplicationNotFound,
            "Application",
            id.to_string(),
        ),
        PageError::Store(e) => storage_failure(e),
    }
}

/// The answer to a refused or failed password replacement.
fn password_refusal(e: sid::password::PasswordError) -> Status {
    use sid::password::PasswordError as E;
    match e {
        E::Page(e) => page_refusal(e),
        E::InvalidField { field, reason } => invalid_field(field, reason),
        E::MissingField(field) => missing_field(field),
        E::CredentialNotFound(id) => credential_not_found(id),
        E::ChangedConcurrently => changed_concurrently(),
        E::AuthenticationFailed => authentication_failed(),
        E::NotConfigured(feature) => not_configured(feature),
        E::ResetExpired => ceremony_expired("password reset"),
        E::ResetUsed(session) => {
            ApiError::new(ErrorReason::InvalidState, "the reset link was already used")
                .with_precondition("RESET_SESSION_STATE", session, "used")
                .into()
        }
        E::ResetUnverified(session) => {
            ApiError::new(ErrorReason::InvalidState, "the reset is not verified yet")
                .with_precondition("RESET_SESSION_STATE", session, "unverified")
                .into()
        }
        E::ResetTokenInvalid => {
            ApiError::new(ErrorReason::TokenInvalid, "the reset link is not valid").into()
        }
        E::UpgradeExpired => ceremony_expired("password migration"),
        E::Enrollment(e) => e.into_status(),
        E::Operation(e) => e.into_status(),
        E::SignIn(e) => sign_in_refusal(e),
        E::Store(e) => storage_failure(e),
        E::Internal => ApiError::internal().into(),
    }
}

/// The first factors of accounts the host assigned, and the console page
/// that opens their enrollment contexts and continues them.
struct FirstFactors {
    enrollments: sid::first_factor::FirstFactorEnrollments,
    console: Arc<dyn sid_infra::authn::access::AdmittedOrigins>,
}

pub struct AuthServiceImpl {
    pub(crate) storage: Arc<dyn StorageBackend>,
    /// What callers' tokens are verified with.
    tokens: Arc<TokenVerifier>,
    pub(crate) opaque_zkpp: Arc<arc_swap::ArcSwap<Option<Arc<ZkppOpaqueServer>>>>,
    pub(crate) revocation_cache: Arc<RevocationCache>,
    pub(crate) feature_flags: FeatureFlagService,
    /// Password registrations, changes and resets between their steps, and
    /// the history evaluator and checker they use.
    pub(crate) password_ops: Arc<sid::password_operation::PasswordOperations>,
    /// The history evaluator, when it runs in this process.
    history_evaluation: Option<Arc<sid_authn::password_operation::HistoryEvaluation>>,
    /// Passkey binding and sign-in ceremonies.
    passkeys: sid::passkey::Passkeys,
    /// Second factors: TOTP and recovery codes, step-ups and their pending
    /// ceremonies.
    second_factors: sid::second_factor::SecondFactors,
    /// Upgrades of imported password hashes between their steps.
    imported_passwords: sid::password::ImportedPasswordUpgrades,
    /// Magic links for Corporate Profiles; `None` when the instance has not enabled
    /// them, which is the default.
    pub(crate) magic_link: Option<Arc<MagicLinkService>>,
    /// OTP passwordless authentication (email/phone code).
    pub(crate) otp: Arc<OtpService>,
    /// Password resets by emailed link; `None` where this installation opens
    /// no emailed link.
    password_resets: Option<sid::password::ResetLinks>,
    /// The pages sign-ins, emailed links and registrations open; `None` in a
    /// composition that serves no page.
    action_pages: Option<Arc<sid::action_pages::ActionPages>>,
    /// The OAuth endpoints of this installation's issuers, and what sign-in
    /// shares with them: issuers, client authentication, targets, signers,
    /// sender proofs and the login requirements.
    oauth: sid::oauth::OAuth,
    /// Whether the login requirements are the host's, not
    /// `security_policy`'s fixed ones.
    host_login_policy: bool,
    /// Issuer URL (e.g., "https://sid.example.com").
    issuer: String,
    /// Its origin (scheme and authority): the prefix of every URI a sender
    /// proof names, never taken from a request.
    public_origin: String,
    /// Signing users in once a ceremony verified them: the sign-in rules,
    /// attempt counters, the security policy, the IdP session cookie and
    /// session delivery.
    sign_ins: sid::sign_in::SignIn,
    /// Origin of the browser sign-in page: a ceremony it runs sets the IdP
    /// session cookie. None sets no cookie.
    sign_in_origin: Option<url::Origin>,
    /// The enrollment mode the deployment pins over the stored one.
    /// Self-registration: its admission, held identifiers and the commit of
    /// a new account.
    registration: sid::registration::Registration,
    /// Passwordless self-registrations between their steps.
    email_registrations: sid::email_registration::EmailRegistrations,
    /// The first factors of accounts the host assigned, continued by their
    /// enrollment context; none where the host assigns no account.
    first_factors: Option<FirstFactors>,
    /// Where the host decides whether a page may take the issuer's local
    /// sign-in (a hosted site's routing owner); none where the installation's
    /// own sign-in page is the only page that runs its ceremonies.
    local_admission: Option<Arc<dyn sid_authn::login_policy::LocalSignInAdmission>>,
    /// The installation's entry connections: an issuer with a live
    /// provisioned connection offers its federated entry.
    entry_connections: Option<Arc<sid::entry_connections::EntryConnections>>,
    /// Where the installation's settings place its console now: a sign-in
    /// page's continuation may be one of its pages, for a direct sign-in.
    console: Option<Arc<sid::web_settings::WebSettingsAdmin>>,
    /// Pages of the host composition at each issuer a sign-in may also
    /// return to.
    host_pages: Vec<super::federated_entry_service::HostContinuation>,
    /// Browser authorization requests kept while the user signs in, by
    /// reference, shared by every replica.
    authorizations: sid::oauth::authorization::Authorizations,
    /// The end-session endpoint, with the logout confirmations it offered.
    end_sessions: sid::oauth::end_session::EndSessions,
    /// Ends a browser's installation session with its tokens, client logout
    /// and revoked event, as every other session end does.
    cascade: Arc<RevocationCascadeService>,
}

pub use sid::sign_in::completions::AdmittedCompletion;

/// What an upstream sign-in request tells about who completes it, read
/// before its state is consumed.
pub(crate) struct UpstreamCeremony {
    /// The sign-ins at the issuer the callback was addressed to.
    sign_ins: sid::sign_in::SignIn,
    client: CeremonyClient,
    client_ip: Option<std::net::IpAddr>,
    user_agent: Option<String>,
    captcha_pass: Option<String>,
}

impl UpstreamCeremony {
    /// Who completes the sign-in, as the engine takes it.
    fn completer(&self) -> sid::sign_in::completions::Completer<'_> {
        sid::sign_in::completions::Completer {
            client: self.client,
            client_ip: self.client_ip,
            context: AttemptContext {
                captcha_pass: self.captcha_pass.as_deref(),
                user_agent: self.user_agent.as_deref(),
            },
        }
    }
}

impl AuthServiceImpl {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        oauth2: Arc<OAuth2Server>,
        webauthn: Option<Arc<WebAuthnServer>>,
        jwt: Option<Arc<JwtService>>,
        tokens: Arc<TokenVerifier>,
        opaque_router: Arc<OpaqueRouter>,
        opaque_zkpp: Arc<arc_swap::ArcSwap<Option<Arc<ZkppOpaqueServer>>>>,
        revocation_cache: Arc<RevocationCache>,
        feature_flags: FeatureFlagService,
        magic_link: Option<Arc<MagicLinkService>>,
        otp: Arc<OtpService>,
        issuers: Arc<sid_authn::issuer::IssuerRegistry>,
        installation_org: sid_core::models::OrgId,
        issuer: String,
        captcha_provider: Arc<dyn sid_authn::captcha::CaptchaProvider>,
        cache_backend: Arc<dyn CacheBackend>,
        ip_intelligence: Arc<IpIntelligenceAggregator>,
        geoip: Arc<GeoIpChain>,
        key_manager: Arc<dyn sid_keys::KeyManager>,
        cascade: Arc<RevocationCascadeService>,
        authz: Arc<sid_authz::CeAuthzEngine<dyn StorageBackend>>,
        password_history: sid_authn::password_operation::PasswordHistoryAuthority,
    ) -> Self {
        let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = storage.clone();
        let captcha_gate =
            sid_authn::captcha::CaptchaGate::new(ceremonies.clone(), key_manager.clone());
        let (password_ops, history_evaluation) =
            sid::password_operation::PasswordOperations::with_authority(
                storage.clone(),
                ceremonies.clone(),
                key_manager.clone(),
                installation_org,
                password_history,
            );
        let password_ops = Arc::new(password_ops);
        let oauth = sid::oauth::OAuth::new(sid::oauth::OAuthParts {
            storage: storage.clone(),
            oauth2,
            jwt: jwt.clone(),
            issuers,
            installation_org,
            authz,
            revocation: revocation_cache.clone(),
            cascade: cascade.clone(),
            cache: cache_backend,
            login_policy: Arc::new(sid_authn::login_policy::FixedLoginPolicy::of(
                &SecurityPolicy::ce_default(),
            )),
            installation_url: issuer.clone(),
            keys: key_manager.clone(),
        });
        let registration = sid::registration::Registration::new(
            storage.clone(),
            key_manager.clone(),
            issuer.clone(),
        );
        let serves_passkeys = webauthn.is_some();
        let passkeys =
            sid::passkey::Passkeys::new(webauthn.clone(), ceremonies.clone(), key_manager.clone());
        let email_registrations = sid::email_registration::EmailRegistrations::new(
            storage.clone(),
            ceremonies.clone(),
            key_manager.clone(),
        );
        let second_factors = sid::second_factor::SecondFactors::new(
            webauthn,
            issuer.clone(),
            ceremonies.clone(),
            key_manager.clone(),
        );
        let sign_ins = sid::sign_in::SignIn::new(sid::sign_in::SignInParts {
            storage: storage.clone(),
            jwt,
            revocation: revocation_cache.clone(),
            issuer: issuer.clone(),
            anomaly: Arc::new(AnomalyDetector::ce_default(ceremonies.clone())),
            ip_intelligence,
            geoip,
            captcha_gate,
            captcha_provider,
            opaque: opaque_router,
            keys: key_manager.clone(),
            passkeys: serves_passkeys,
        });
        Self {
            storage,
            tokens,
            opaque_zkpp,
            revocation_cache,
            feature_flags,
            password_ops,
            history_evaluation,
            passkeys,
            second_factors,
            imported_passwords: sid::password::ImportedPasswordUpgrades::new(
                ceremonies.clone(),
                key_manager.clone(),
            ),
            authorizations: sid::oauth::authorization::Authorizations::new(
                ceremonies.clone(),
                key_manager.clone(),
            ),
            end_sessions: sid::oauth::end_session::EndSessions::new(
                ceremonies.clone(),
                key_manager,
            ),
            magic_link,
            otp,
            password_resets: None,
            action_pages: None,
            oauth,
            host_login_policy: false,
            public_origin: url::Url::parse(&issuer)
                .expect("the installation URL is validated at start-up")
                .origin()
                .ascii_serialization(),
            issuer,
            sign_ins,
            sign_in_origin: None,
            registration,
            email_registrations,
            first_factors: None,
            local_admission: None,
            entry_connections: None,
            console: None,
            host_pages: Vec::new(),
            cascade,
        }
    }

    /// Read a sign-in page's continuation as a page of the console `web`
    /// places, read at each use, when it is no authorization request.
    pub fn with_console(mut self, web: Arc<sid::web_settings::WebSettingsAdmin>) -> Self {
        self.console = Some(web);
        self
    }

    /// Let a sign-in also return to the host's pages `pages`: the federated
    /// entry and the sign-in page's context accept the same ones.
    #[must_use]
    pub fn with_host_continuations(
        mut self,
        pages: Vec<super::federated_entry_service::HostContinuation>,
    ) -> Self {
        self.host_pages = pages;
        self
    }

    /// Decide through `admission` whether a page may take the issuer's local
    /// sign-in: the branches a sign-in page is offered and every local
    /// ceremony's start and completion follow it.
    pub fn with_local_sign_in_admission(
        mut self,
        admission: Arc<dyn sid_authn::login_policy::LocalSignInAdmission>,
    ) -> Self {
        self.local_admission = Some(admission);
        self
    }

    /// Offer the federated entry of an issuer whose provisioned connection
    /// among `connections` is live.
    pub fn with_entry_connections(
        mut self,
        connections: Arc<sid::entry_connections::EntryConnections>,
    ) -> Self {
        self.entry_connections = Some(connections);
        self
    }

    /// Continue the first password of accounts the host assigned through
    /// `enrollments`: a password registration presenting an enrollment
    /// context cookie enrolls that context's account, from the sign-in page
    /// or from the `console` page that opened the context.
    pub fn with_first_factor_enrollments(
        mut self,
        enrollments: sid::first_factor::FirstFactorEnrollments,
        console: Arc<dyn sid_infra::authn::access::AdmittedOrigins>,
    ) -> Self {
        self.first_factors = Some(FirstFactors {
            enrollments,
            console,
        });
        self
    }

    /// The sign-ins at `issuer`, with the session cookie its handle names.
    fn sign_ins_at(&self, issuer: &OidcIssuer) -> sid::sign_in::SignIn {
        self.sign_ins
            .at_issuer_of(sid_authn::browser_session::BrowserCookie::for_issuer(
                &issuer.handle,
            ))
    }

    /// The sign-ins at the issuer the route of `request` addressed; at the
    /// base issuer for a request addressed to the root.
    fn sign_ins_of<T>(&self, request: &Request<T>) -> sid::sign_in::SignIn {
        match request
            .extensions()
            .get::<sid_authn::issuer::AddressedIssuer>()
        {
            Some(addressed) => self.sign_ins_at(&addressed.0),
            None => self.sign_ins.clone(),
        }
    }

    /// Open the browser enrollment context of the installation's Work
    /// `account` for its `holder`, asked by `request`: the answer's
    /// `InstallationWorkEnrollment` and the `set-cookie` value delivering
    /// its secret. `None` when this authority enrolls no assigned account.
    #[allow(clippy::result_large_err)]
    pub(crate) async fn open_work_enrollment<T>(
        &self,
        request: &Request<T>,
        account: sid_core::models::ProfileId,
        holder: sid_core::models::ProfileId,
    ) -> Result<Option<(InstallationWorkEnrollment, String)>, Status> {
        let Some(FirstFactors { enrollments, .. }) = &self.first_factors else {
            return Ok(None);
        };
        let opened = enrollments
            .open_for_holder(account, holder)
            .await
            .map_err(first_factor_refusal)?;
        let csrf = opened.csrf.ok_or_else(|| {
            internal(
                "open the Work's enrollment",
                "a browser context without CSRF",
            )
        })?;
        let cookie = self
            .enrollment_cookie(request)
            .set(&opened.secret, opened.expires_in);
        Ok(Some((
            InstallationWorkEnrollment {
                expires_in: opened.expires_in,
                browser_csrf: csrf,
            },
            cookie,
        )))
    }

    /// The cookie a browser holds an assigned account's enrollment context
    /// in, named after the session cookie of the issuer `request` addressed.
    fn enrollment_cookie<T>(
        &self,
        request: &Request<T>,
    ) -> sid_authn::browser_session::BrowserCookie {
        sid_authn::browser_session::BrowserCookie::new(&sid_infra::route::enrollment_cookie(
            self.sign_ins_of(request).cookie().name(),
        ))
        .expect("a session cookie name extended by a token is a cookie name")
    }

    /// The enrollments and the enrollment context a browser's `request`
    /// presents with its CSRF header; `None` when this authority enrolls no
    /// assigned account or the request carries no such context, which is an
    /// ordinary registration. A context is continued on the sign-in page or
    /// on the console page that opened it, by one exact Origin (RFC 6454
    /// §7); the console is admitted for nothing but a presented context.
    #[allow(clippy::result_large_err)]
    async fn presented_enrollment<'a, T>(
        &'a self,
        request: &'a Request<T>,
    ) -> Result<
        Option<(
            &'a sid::first_factor::FirstFactorEnrollments,
            sid::email_registration::Presented<'a>,
        )>,
        Status,
    > {
        let Some(FirstFactors {
            enrollments,
            console,
        }) = &self.first_factors
        else {
            return Ok(None);
        };
        let metadata = request.metadata();
        let values = |name| {
            metadata
                .get_all(name)
                .iter()
                .filter_map(|value| value.to_str().ok())
        };
        let secret = self.enrollment_cookie(request).secret(values("cookie"));
        match self.page_client(metadata, request.extensions().get()).await {
            Ok(CeremonyClient::Browser) => {}
            Ok(CeremonyClient::Native) => return Ok(None),
            Err(not_sign_in_page) => {
                let mut origins = metadata.get_all("origin").iter();
                let from_console = match (secret.is_some(), origins.next(), origins.next()) {
                    (true, Some(origin), None) => match origin.to_str() {
                        Ok(origin) => console.admits(origin).await,
                        Err(_) => false,
                    },
                    _ => false,
                };
                if !from_console {
                    return Err(not_sign_in_page);
                }
            }
        }
        let Some(secret) = secret else {
            return Ok(None);
        };
        Ok(Some((
            enrollments,
            sid::email_registration::Presented::Cookie {
                secret,
                csrf: values(sid_authn::browser_session::CSRF_HEADER).collect(),
            },
        )))
    }

    /// The cookie a browser holds its passwordless registration's context
    /// in: named after the session cookie of the issuer `sign_ins` are at, so
    /// issuers sharing a host keep their registrations apart.
    fn registration_cookie(
        sign_ins: &sid::sign_in::SignIn,
    ) -> sid_authn::browser_session::BrowserCookie {
        sid_authn::browser_session::BrowserCookie::new(&sid_infra::route::registration_cookie(
            sign_ins.cookie().name(),
        ))
        .expect("a session cookie name extended by a token is a cookie name")
    }

    /// The registration context `request` presents: a browser's cookie with
    /// its CSRF header from the exact sign-in page, or a native client's
    /// bearer. The page's other origins and a missing context are refused
    /// before anything is read.
    async fn presented_registration<'a, T>(
        &self,
        request: &'a Request<T>,
    ) -> Result<sid::email_registration::Presented<'a>, Status> {
        let metadata = request.metadata();
        let values = |name| {
            metadata
                .get_all(name)
                .iter()
                .filter_map(|value| value.to_str().ok())
        };
        match self
            .page_client(metadata, request.extensions().get())
            .await?
        {
            CeremonyClient::Browser => {
                let secret = Self::registration_cookie(&self.sign_ins_of(request))
                    .secret(values("cookie"))
                    .ok_or_else(|| ceremony_expired("registration"))?;
                Ok(sid::email_registration::Presented::Cookie {
                    secret,
                    csrf: values(sid_authn::browser_session::CSRF_HEADER).collect(),
                })
            }
            CeremonyClient::Native => {
                let bearer = sid_infra::authn::caller::bearer_token(request)?;
                let secret = sid_authn::browser_session::BrowserSecret::decode(bearer)
                    .ok_or_else(|| ceremony_expired("registration"))?;
                Ok(sid::email_registration::Presented::Bearer(secret))
            }
        }
    }

    /// The registration context a password step of `request` continues, as
    /// [`Self::presented_registration`] reads it; `None` for an ordinary
    /// registration. A browser says so by the context's CSRF header: its
    /// cookie alone is sent along with any registration of that browser. A
    /// native client does by a bearer that is a context's secret.
    async fn continued_registration<'a, T>(
        &self,
        request: &'a Request<T>,
    ) -> Result<Option<sid::email_registration::Presented<'a>>, Status> {
        let metadata = request.metadata();
        let continued = metadata.contains_key(sid_authn::browser_session::CSRF_HEADER)
            || sid_infra::authn::caller::bearer_token(request).is_ok_and(|bearer| {
                sid_authn::browser_session::BrowserSecret::decode(bearer).is_some()
            });
        if continued {
            self.presented_registration(request).await.map(Some)
        } else {
            Ok(None)
        }
    }

    /// Set the IdP session cookie on ceremonies the sign-in page at
    /// `sign_in` runs.
    pub fn with_sign_in_page(mut self, sign_in: &url::Url) -> Self {
        self.sign_in_origin = Some(sign_in.origin());
        self
    }

    /// Open sign-ins, emailed links and registrations on the pages `pages`
    /// chooses, and run ceremonies for the pages it names.
    pub fn with_action_pages(mut self, pages: Arc<sid::action_pages::ActionPages>) -> Self {
        self.action_pages = Some(pages);
        self
    }

    /// Start password resets through `resets`.
    pub fn with_password_resets(mut self, resets: sid::password::ResetLinks) -> Self {
        self.password_resets = Some(resets);
        self
    }

    /// Name the base issuer's IdP session cookie `cookie`, the one its handle
    /// derives (`BrowserCookie::for_issuer`): what a request addressed to the
    /// root sets and reads.
    pub fn with_browser_cookie(
        mut self,
        cookie: sid_authn::browser_session::BrowserCookie,
    ) -> Self {
        self.sign_ins.set_cookie(cookie);
        self
    }

    /// The base issuer's IdP session cookie; every other issuer has its own.
    pub fn browser_cookie(&self) -> &sid_authn::browser_session::BrowserCookie {
        self.sign_ins.cookie()
    }

    /// The security policy sign-ins follow.
    fn security_policy(&self) -> &SecurityPolicy {
        self.sign_ins.policy()
    }

    /// The OAuth endpoints of this installation's issuers.
    pub(crate) fn oauth(&self) -> &sid::oauth::OAuth {
        &self.oauth
    }

    /// Sign-ins by mailbox over `sign_ins`.
    fn email_sign_in<'a>(
        &'a self,
        sign_ins: &'a sid::sign_in::SignIn,
    ) -> sid::email_sign_in::EmailSignIn<'a> {
        sid::email_sign_in::EmailSignIn::new(sign_ins, self.oauth.login_policy())
    }

    /// Password replacement over `sign_ins` and this service's operations.
    fn passwords<'a>(&'a self, sign_ins: &'a sid::sign_in::SignIn) -> sid::password::Passwords<'a> {
        sid::password::Passwords::new(sign_ins, &self.password_ops, self.oauth.login_policy())
    }

    /// Resets of forgotten passwords over `sign_ins`, where this service
    /// mails their links.
    fn password_resets<'a>(
        &'a self,
        sign_ins: &'a sid::sign_in::SignIn,
    ) -> sid::password::PasswordResets<'a> {
        sid::password::PasswordResets::new(
            sign_ins,
            &self.password_ops,
            self.oauth.login_policy(),
            self.password_resets.as_ref(),
        )
    }

    /// Who completes a sign-in ceremony sent with `metadata`: a native
    /// client, or this authority's sign-in page.
    #[allow(clippy::result_large_err)]
    fn ceremony_client(
        &self,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Result<CeremonyClient, Status> {
        sid_infra::authn::ceremony::ceremony_client(metadata, self.sign_in_origin.as_ref())
    }

    /// The client address of `request`; a call whose address did not resolve
    /// is refused before anything counts it.
    fn client_ip<T>(&self, request: &Request<T>) -> Result<Option<std::net::IpAddr>, Status> {
        #[cfg(feature = "http")]
        return sid_infra::http::client_ip(request);
        #[cfg(not(feature = "http"))]
        Ok(request.remote_addr().map(|addr| addr.ip()))
    }

    /// Override the security policy (useful for testing conditional access
    /// wiring); its login requirements apply unless the host states its own.
    pub fn with_security_policy(mut self, policy: SecurityPolicy) -> Self {
        if !self.host_login_policy {
            self.oauth
                .set_login_policy(Arc::new(sid_authn::login_policy::FixedLoginPolicy::of(
                    &policy,
                )));
        }
        self.sign_ins.set_policy(policy);
        self
    }

    /// Read the login requirements from `source`, the host's policy, instead
    /// of this installation's fixed ones: every sign-in and authorization
    /// asks it, and commits only under the fence it states.
    pub fn with_login_policy(
        mut self,
        source: Arc<dyn sid_authn::login_policy::LoginPolicySource>,
    ) -> Self {
        self.oauth.set_login_policy(source);
        self.host_login_policy = true;
        self
    }

    /// Make the proofs of this installation's own Profiles for sign-ins at
    /// other organizations with `presentations`, the host's signer.
    pub fn with_own_presentations(
        mut self,
        presentations: Arc<dyn sid::oauth::OwnPresentations>,
    ) -> Self {
        self.oauth.set_own_presentations(presentations);
        self
    }

    /// Verify the admissions other organizations' federation sites were
    /// registered on, at each use of their clients, with `identities`.
    pub fn with_site_evidence(
        mut self,
        identities: Arc<dyn sid_fed::recipient::PresentedIdentities>,
    ) -> Self {
        self.oauth.set_site_evidence(identities);
        self
    }

    /// Confirm the invitations `delivered` here to the sites that name them
    /// in their sign-in requests.
    pub fn with_delivered_invitations(
        mut self,
        delivered: sid::federation_site::DeliveredInvitations,
    ) -> Self {
        self.oauth.set_delivered_invitations(delivered);
        self
    }

    /// The magic-link service, or FEATURE_NOT_CONFIGURED when the instance has
    /// not enabled magic links. The answer does not depend on the address asked
    /// about.
    #[allow(clippy::result_large_err)]
    fn require_magic_links(&self) -> Result<&MagicLinkService, Status> {
        self.magic_link
            .as_deref()
            .ok_or_else(|| not_configured("magic_links"))
    }

    /// The installation's public origin, which every URI a sender proof
    /// names starts with.
    pub(crate) fn public_origin(&self) -> &str {
        &self.public_origin
    }

    /// The application key `proof` binds to the ceremony whose echoed
    /// reference is `reference`, none without a proof.
    async fn native_ceremony_key(
        &self,
        proof: Option<&NativeProof>,
        reference: &[u8],
    ) -> Result<Option<String>, Status> {
        match proof {
            Some(proof) => Ok(Some(
                proof.ceremony_key(self.oauth.dpop(), reference).await?,
            )),
            None => Ok(None),
        }
    }

    /// Who binds a second factor in `request`: a sign-in's pending context
    /// when it presents one, otherwise the caller's session.
    async fn enroller<T>(&self, request: &Request<T>) -> Result<Enroller, Status> {
        // Without a token only the sign-in page's pending context can enroll:
        // its refusal (a missing CSRF token, another origin) is the answer,
        // not the absent token a session would present.
        if request.metadata().get("authorization").is_none() {
            return match self.factor_caller(request).await? {
                FactorCaller::Pending(pending, _) => Ok(Enroller::SignIn(Box::new(pending))),
                FactorCaller::Completed(_) | FactorCaller::StepUp(_) => Err(session_ended()),
            };
        }
        if let Ok(FactorCaller::Pending(pending, _)) = self.factor_caller(request).await {
            return Ok(Enroller::SignIn(Box::new(pending)));
        }
        Ok(Enroller::Session(self.caller_claims(request).await?.caller))
    }

    /// The live pending sign-in a passkey registration start of `request`
    /// proves, as a second factor of it would; any other caller, a completed
    /// context included, is refused as signed out.
    async fn pending_registration_context<T>(
        &self,
        request: &Request<T>,
    ) -> Result<(sid_core::models::Session, CeremonyClient), Status> {
        match self
            .second_factor_request(
                request,
                "/sid.v1.authn.AuthService/WebAuthnRegistrationStart",
            )
            .await?
        {
            Ok((FactorCaller::Pending(pending, client), _)) => Ok((pending, client)),
            _ => Err(session_ended()),
        }
    }

    /// The caller's verified access token and the caller it stands for
    /// (signature, issuer, audience, expiry, revocation, sender constraint).
    #[allow(clippy::result_large_err)]
    async fn caller_claims<T>(
        &self,
        request: &Request<T>,
    ) -> Result<sid_authn::caller::Verified, Status> {
        sid_infra::authn::caller::verify_request(request, &self.tokens, &self.revocation_cache)
            .await
    }

    /// The authenticated caller of `request`.
    #[allow(clippy::result_large_err)]
    async fn caller<T>(&self, request: &Request<T>) -> Result<sid_authn::caller::Caller, Status> {
        sid_infra::authn::caller::authenticate(request, &self.tokens, &self.revocation_cache).await
    }

    /// Who verifies the second factor of `request` to `rpc` and the native
    /// application key its fresh proof binds to the pending context it
    /// presents (a completed context's key goes with the context), or the
    /// browser's own session a completion already installed. A step-up
    /// renews nothing and takes no proof.
    async fn second_factor_request<T>(
        &self,
        request: &Request<T>,
        rpc: &str,
    ) -> Result<Result<(FactorCaller, Option<String>), sid_core::models::Session>, Status> {
        let mut caller = match self.factor_request(request).await? {
            FactorRequest::Caller(caller) => caller,
            FactorRequest::SignedIn(session) => return Ok(Err(session)),
        };
        let native = match &caller {
            FactorCaller::Pending(_, client) => {
                NativeProof::of(request, *client, self.public_origin(), rpc)?
            }
            FactorCaller::Completed(CompletedContext::Native { .. }) => {
                NativeProof::of(request, CeremonyClient::Native, self.public_origin(), rpc)?
            }
            FactorCaller::Completed(CompletedContext::Browser { .. }) => None,
            FactorCaller::StepUp(_) => {
                if request.metadata().get(PROOF_METADATA).is_some() {
                    return Err(super::native_session::field_refused(
                        PROOF_METADATA,
                        "a step-up renews no session",
                    ));
                }
                None
            }
        };
        let native_key = match &native {
            Some(_) => {
                let pending = sid_infra::authn::caller::bearer_token(request)?.to_owned();
                self.native_ceremony_key(native.as_ref(), pending.as_bytes())
                    .await?
            }
            None => None,
        };
        if let FactorCaller::Completed(CompletedContext::Native { key, .. }) = &mut caller {
            key.clone_from(&native_key);
        }
        Ok(Ok((caller, native_key)))
    }

    /// The step-up a token's own step-up committed and stopped it with,
    /// before its response arrived: the token, still signed by this issuer,
    /// receives only what that step-up committed, with the session it names.
    /// `None` when the request's token committed no step-up.
    async fn committed_token_step_up<T>(
        &self,
        request: &Request<T>,
    ) -> Result<Option<(SessionId, sid::second_factor::StepUpCompleted)>, Status> {
        let Some(claims) = sid_infra::authn::caller::bearer_token(request)
            .ok()
            .and_then(|token| self.tokens.validate_access_token(token).ok())
        else {
            return Ok(None);
        };
        let Some(completed) = self
            .second_factors
            .step_up_redeliver(&self.sign_ins, &claims)
            .await
            .map_err(second_factor_refusal)?
        else {
            return Ok(None);
        };
        let session = SessionId::parse(&claims.sid)
            .map_err(|e| internal("read session id of a verified token", e))?;
        Ok(Some((session, completed)))
    }

    /// The answer to a second-factor verification from a browser whose
    /// completion already installed `session`'s cookie: that session, with
    /// no effect and no new credential.
    async fn already_signed_in(
        &self,
        session: &sid_core::models::Session,
        remaining_codes: Option<i32>,
    ) -> Result<Response<MfaVerifyResponse>, Status> {
        let expires_in = self
            .sign_ins
            .current_sign_in(self.oauth.login_policy(), session)
            .await
            .map_err(sign_in_refusal)?;
        Ok(Response::new(MfaVerifyResponse {
            verified: true,
            session_id: Some(session.id.into()),
            expires_in: Some(expires_in),
            redirect_to: None,
            remaining_codes,
            // A signed-in session owes no registration.
            enrollable_factors: Vec::new(),
        }))
    }

    /// The sign-in page's browser session a cookie-authenticated step-up in
    /// `request` names: only the exact sign-in page steps up by its cookie,
    /// with that session's CSRF token. A pending admitted sign-in is
    /// completed by the step-up; any other pending sign-in completes with
    /// its second factor instead. A cookie no session holds any more is the
    /// context of a committed step-up or completion, which may only receive
    /// that result again.
    async fn browser_step_up_session<T>(
        &self,
        request: &Request<T>,
    ) -> Result<BrowserStepUp, Status> {
        let metadata = request.metadata();
        let addressed = request.extensions().get();
        if self.page_client(metadata, addressed).await? != CeremonyClient::Browser {
            return Err(session_ended());
        }
        use sid_infra::authn::second_factor::{BrowserFactor, browser_factor};
        let sign_ins = self.sign_ins_of(request);
        match browser_factor(metadata, sign_ins.cookie(), self.storage.as_ref()).await? {
            // A step-up of a live session, or of a sign-in the issuer's own
            // ceremony began, is the issuer's local ceremony: only a page
            // that may take the local sign-in now performs it, the
            // configured page included. The continuation of a return the
            // issuer admitted is no local start, and a committed result is
            // only returned.
            BrowserFactor::SignedIn(session) => {
                self.admit_local_branch(metadata, addressed).await?;
                Ok(BrowserStepUp::Live(Box::new(session)))
            }
            // Another operation's token steps no session up; it may only ask
            // for the result of the operation that installed this cookie: a
            // pending sign-in's completion or this session's own step-up,
            // its body lost after the cookie arrived.
            BrowserFactor::Installed { session, csrf } => {
                let installed = sign_ins
                    .installed_by_completion(self.oauth.login_policy(), &csrf, &session)
                    .await
                    .map_err(sign_in_refusal)?
                    || self
                        .second_factors
                        .installed_by_step_up(&sign_ins, &csrf, &session)
                        .await
                        .map_err(second_factor_refusal)?;
                if installed {
                    Ok(BrowserStepUp::Installed(Box::new(session)))
                } else {
                    BrowserFactor::Installed { session, csrf }
                        .session_action()
                        .and(Err(session_ended()))
                }
            }
            BrowserFactor::Pending(session) => {
                if session.external_sign_in.is_none() {
                    self.admit_local_branch(metadata, addressed).await?;
                }
                let continues = sign_ins
                    .continues_by_step_up(self.oauth.login_policy(), &session)
                    .await
                    .map_err(sign_in_refusal)?;
                if continues {
                    Ok(BrowserStepUp::Pending(Box::new(session)))
                } else {
                    Err(second_factor_refusal(
                        sid::second_factor::SecondFactorError::SessionProvisional(session.id),
                    ))
                }
            }
            BrowserFactor::Completed(
                sid_authn::second_factor::pending::CompletedContext::Browser { secret, csrf },
            ) => Ok(BrowserStepUp::Completed { secret, csrf }),
            BrowserFactor::Completed(_) => Err(session_ended()),
        }
    }

    /// The pending sign-in a native step-up of `request` to `rpc` continues,
    /// by the pending token it presents (with the native proof the sign-in's
    /// key binds), or the completed context of that token; `None` for a
    /// request presenting no pending sign-in's token, which steps up a
    /// session as before. A pending sign-in that does not continue by a
    /// step-up completes with its second factor instead and is refused here.
    async fn native_step_up_pending<T>(
        &self,
        request: &Request<T>,
        rpc: &str,
    ) -> Result<Option<(FactorCaller, Option<String>)>, Status> {
        use sid_authn::caller::FactorToken;
        if !matches!(
            sid_infra::authn::caller::verify_factor_request(
                request,
                &self.tokens,
                &self.revocation_cache
            )
            .await,
            Ok(FactorToken::Pending(_) | FactorToken::Ended(_))
        ) {
            return Ok(None);
        }
        let (caller, native_key) = match self.second_factor_request(request, rpc).await? {
            Ok(found) => found,
            Err(_) => return Err(session_ended()),
        };
        if let FactorCaller::Pending(pending, _) = &caller
            && !self
                .sign_ins
                .continues_by_step_up(self.oauth.login_policy(), pending)
                .await
                .map_err(sign_in_refusal)?
        {
            return Err(second_factor_refusal(
                sid::second_factor::SecondFactorError::SessionProvisional(pending.id),
            ));
        }
        Ok(Some((caller, native_key)))
    }

    /// The live session, or the pending admitted sign-in, the exact sign-in
    /// page's cookie in `request` names at this authority, for an
    /// origin-checked context read; `None` for any other caller, no cookie,
    /// or a session ended or expired, or pending for anything else. The read
    /// itself supplies the CSRF token, so none is required here.
    async fn browser_page_session<T>(
        &self,
        request: &Request<T>,
    ) -> Result<Option<PageSession>, Status> {
        let metadata = request.metadata();
        let addressed = request.extensions().get();
        if !matches!(
            self.page_client(metadata, addressed).await,
            Ok(CeremonyClient::Browser)
        ) {
            return Ok(None);
        }
        let sign_ins = self.sign_ins_of(request);
        let Some(session) = sign_ins
            .browser_session(
                metadata
                    .get_all("cookie")
                    .iter()
                    .filter_map(|value| value.to_str().ok()),
            )
            .await
            .map_err(sign_in_refusal)?
            .filter(|session| !session.is_expired())
        else {
            return Ok(None);
        };
        // A live session's step-up is the issuer's local ceremony: offered
        // only to a page that may take the local sign-in now, the
        // configured page included. An admitted return's continuation is
        // offered whatever the local branch.
        if !session.awaits_second_factor() {
            if self.admit_local_branch(metadata, addressed).await.is_err() {
                return Ok(None);
            }
            return Ok(Some(PageSession::Live(session)));
        }
        let admitted = sign_ins
            .admitted_continuation(&session)
            .await
            .map_err(sign_in_refusal)?
            .is_some();
        Ok(admitted.then_some(PageSession::Pending(session)))
    }

    /// Who verifies a second factor in `request`: a sign-in's pending
    /// context, named by its token or, from the browser sign-in page, by its
    /// cookie with the CSRF token it was given; or an installation session
    /// stepping up, by its token.
    async fn factor_caller<T>(&self, request: &Request<T>) -> Result<FactorCaller, Status> {
        match self.factor_request(request).await? {
            FactorRequest::Caller(caller) => Ok(caller),
            FactorRequest::SignedIn(_) => Err(session_ended()),
        }
    }

    /// What a second-factor verification in `request` presents (see
    /// [`Self::factor_caller`]); also the browser whose completion already
    /// installed its session cookie before the response was lost, and the
    /// context of a completion that committed.
    async fn factor_request<T>(&self, request: &Request<T>) -> Result<FactorRequest, Status> {
        let metadata = request.metadata();
        if metadata.get("authorization").is_none() {
            // Only the exact sign-in page completes a pending sign-in with its
            // cookie; a native client presents its token.
            let addressed = request.extensions().get();
            if self.page_client(metadata, addressed).await? != CeremonyClient::Browser {
                return Err(session_ended());
            }
            use sid_infra::authn::second_factor::{BrowserFactor, browser_factor};
            let sign_ins = self.sign_ins_of(request);
            return Ok(
                match browser_factor(metadata, sign_ins.cookie(), self.storage.as_ref()).await? {
                    BrowserFactor::Pending(session) => {
                        // A pending sign-in whose first factor was the
                        // issuer's own ceremony completes only while the
                        // page may still take the local sign-in; the
                        // continuation of a return or upstream sign-in the
                        // issuer admitted is no local start.
                        if session.external_sign_in.is_none() {
                            self.admit_local_branch(metadata, addressed).await?;
                        }
                        FactorRequest::Caller(FactorCaller::Pending(
                            session,
                            CeremonyClient::Browser,
                        ))
                    }
                    BrowserFactor::Completed(completed) => {
                        FactorRequest::Caller(FactorCaller::Completed(completed))
                    }
                    // The cookie the pending context's completion installed
                    // before its body was lost, with that operation's token:
                    // only that completion's result, answered with no cookie
                    // set and no effect. Another session, or a session's own
                    // token, is no completion of this operation.
                    BrowserFactor::Installed { session, csrf } => {
                        if !sign_ins
                            .installed_by_completion(self.oauth.login_policy(), &csrf, &session)
                            .await
                            .map_err(sign_in_refusal)?
                        {
                            return Err(session_ended());
                        }
                        FactorRequest::SignedIn(session)
                    }
                    BrowserFactor::SignedIn(_) => return Err(session_ended()),
                },
            );
        }
        // The pending context's token is accepted here and nowhere else.
        let (claims, profile_id, pending) = match sid_infra::authn::caller::verify_factor_request(
            request,
            &self.tokens,
            &self.revocation_cache,
        )
        .await?
        {
            sid_authn::caller::FactorToken::Pending(claims) => {
                let caller = sid_authn::caller::Caller::from_claims(&claims).or_status()?;
                (claims, caller.profile_id, true)
            }
            // The token of an ended context: it names the completion it may
            // receive again; the native key is the request's own proof.
            sid_authn::caller::FactorToken::Ended(claims) => {
                let pending = SessionId::parse(&claims.sid)
                    .map_err(|e| internal("read session id of a verified token", e))?;
                return Ok(FactorRequest::Caller(FactorCaller::Completed(
                    CompletedContext::Native { pending, key: None },
                )));
            }
            sid_authn::caller::FactorToken::Session(verified) => {
                verified.require_installation().or_status()?;
                (verified.claims, verified.caller.profile_id, false)
            }
        };
        let session_id = SessionId::parse(&claims.sid)
            .map_err(|e| internal("read session id of a verified token", e))?;
        let Some(session) = self
            .storage
            .get_session(session_id)
            .await
            .map_err(storage_failure)?
        else {
            // A pending context gone before its end reached this process (a
            // completion that committed while its revocation was lost or is
            // still in flight): it names the completion it may receive, as
            // an ended one does; the native key is the request's own proof.
            if pending {
                return Ok(FactorRequest::Caller(FactorCaller::Completed(
                    CompletedContext::Native {
                        pending: session_id,
                        key: None,
                    },
                )));
            }
            return Err(session_ended());
        };
        let session = Some(session)
            .filter(|session| session.profile_id == profile_id)
            .filter(|session| session.awaits_second_factor() == pending)
            .ok_or_else(session_ended)?;
        Ok(FactorRequest::Caller(if pending {
            FactorCaller::Pending(session, CeremonyClient::Native)
        } else {
            FactorCaller::StepUp(session)
        }))
    }

    /// Who completes the upstream sign-in `request`: its client (a browser
    /// off the sign-in page completes nothing), address and device.
    pub(crate) async fn upstream_ceremony<T>(
        &self,
        request: &Request<T>,
    ) -> Result<UpstreamCeremony, Status> {
        Ok(UpstreamCeremony {
            sign_ins: self.sign_ins_of(request),
            client: self
                .page_client(request.metadata(), request.extensions().get())
                .await?,
            client_ip: self.client_ip(request)?,
            user_agent: extract_user_agent(request.metadata()),
            captcha_pass: extract_captcha_pass(request.metadata()),
        })
    }

    /// Sign `profile` in after an upstream identity provider verified the
    /// account `link` links to it, committing only while that link holds. As
    /// every first factor completes: only an active Profile, after
    /// the sign-in security rules for this client, with a session of this
    /// authority's lifetime and limit, or its pending context with the
    /// second factor it owes. The provider, not SID, verified the user: the
    /// session names no `amr` method (RFC 8176 §1) and has basic assurance.
    pub(crate) async fn complete_upstream_sign_in(
        &self,
        profile: &sid_core::models::Profile,
        link: &sid_core::models::UpstreamLinkFence,
        ceremony: &UpstreamCeremony,
    ) -> Result<FirstFactorSignedIn, Status> {
        ceremony
            .sign_ins
            .upstream_sign_in(
                self.oauth.login_policy(),
                profile,
                link,
                ceremony.completer(),
            )
            .await
            .map_err(sign_in_refusal)
    }

    /// Whether the admitted sign-in of the keyed `operation` already
    /// committed its session.
    pub async fn admitted_committed(&self, operation: &str) -> Result<bool, Status> {
        self.sign_ins
            .admitted_committed(operation)
            .await
            .map_err(sign_in_security::sign_in_refusal)
    }

    /// Sign `profile` in at this installation's issuer `at`, whose session
    /// cookie the browser gets, on the accepted evidence of an explicitly
    /// trusted issuer: a host admitted a federated entry (its exact issuer, client
    /// and subject), resolved its Profile through `assignment` (the current
    /// assignment of that issuer's subject), and `authentication` is what the
    /// evidence attests (see `AcceptedEvidence::authentication`). The session
    /// commits only while `assignment` still holds, and a repeat is delivered
    /// only while it does: a retired association admits nothing. It completes as
    /// every sign-in does: only an active Profile, after the sign-in rules
    /// and this authority's policy weigh that authentication, with a session
    /// of this authority's lifetime and limit recording it. `request` is the
    /// browser's return the host checked by its state: its client address
    /// and device are the sign-in's, and the browser gets the IdP session
    /// cookie. `client_id` is the application the sign-in continues to: its
    /// login requirements are the ones weighed; none for a sign-in that
    /// continues no application, under the organization's.
    ///
    /// With `completion`, the host's keyed operation (a federated entry's
    /// return), the session commits with that operation's completion and
    /// its delivery sealed for a lost response: a repeat of the operation
    /// gets the same live session again, after the current checks, never a
    /// second one (the recoverable federation callback completion contract);
    /// a sign-in owing one of the account's enrolled factors gets its pending
    /// context instead, completed at this issuer before it continues.
    /// `admission` holds the session to the login settings an outside
    /// identity was admitted under (see `SignIn::admitted_sign_in`).
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_admitted_sign_in<T>(
        &self,
        at: &OidcIssuer,
        request: &Request<T>,
        profile: &sid_core::models::Profile,
        assignment: sid_core::models::PrincipalAssignmentFence,
        admission: Option<sid_core::models::ActorFence>,
        authentication: &sid_core::models::session::SessionAuthentication,
        client_id: Option<&str>,
        completion: Option<AdmittedCompletion<'_>>,
    ) -> Result<FirstFactorSignedIn, Status> {
        let client_ip = self.client_ip(request)?;
        let user_agent = extract_user_agent(request.metadata());
        let captcha_pass = extract_captcha_pass(request.metadata());
        self.sign_ins_at(at)
            .admitted_sign_in(
                self.oauth.login_policy(),
                profile,
                assignment,
                admission,
                authentication,
                client_id,
                completion,
                client_ip,
                AttemptContext {
                    captcha_pass: captcha_pass.as_deref(),
                    user_agent: user_agent.as_deref(),
                },
            )
            .await
            .map_err(sign_in_refusal)
    }

    /// Whether this installation takes registrations now.
    pub(crate) async fn registration_enabled(&self) -> bool {
        self.feature_flags.is_registration_enabled().await
    }

    /// Refuse to create an account for an upstream sign-in this authority
    /// does not admit, as it refuses a self-registration: the registration
    /// switch, then the effective enrollment policy, the provider's verified
    /// email as the address a domain policy checks. An upstream sign-in
    /// carries no invite.
    pub(crate) async fn admit_upstream_account(
        &self,
        claims: &sid_core::models::MappedClaims,
    ) -> Result<(), Status> {
        let enabled = self.feature_flags.is_registration_enabled().await;
        self.registration
            .admit_upstream(claims, enabled)
            .await
            .map_err(registration_refusal)
    }

    /// Start the registration ceremony `request` names for the
    /// installation's administrative account, on behalf of the signed-in
    /// `presenter` of the claim: the same operation or code session an
    /// ordinary start opens, finished by the ceremony's own finish. The
    /// claim alone admits it, whatever the enrollment policy.
    pub(crate) async fn start_claim(
        &self,
        presenter: sid_core::models::ProfileId,
        request: sid_proto::sid::v1::ClaimInstanceRequest,
    ) -> Result<sid_proto::sid::v1::ClaimInstanceResponse, Status> {
        use sid_proto::sid::v1::claim_instance_request::Start;
        use sid_proto::sid::v1::claim_instance_response::Continuation;
        let continuation = match request.start {
            Some(Start::Password(start)) => {
                let zkpp = self.require_zkpp()?;
                self.registration
                    .start_claim(
                        &self.password_ops,
                        &zkpp,
                        &start.principal,
                        start.claim_token.as_deref().unwrap_or_default(),
                        start.registration_request,
                        presenter,
                    )
                    .await
                    .map(Continuation::Password)
                    .map_err(registration_refusal)?
            }
            Some(Start::Email(start)) => self
                .email_registrations
                .start_claim(
                    &self.registration,
                    &self.passkeys,
                    &self.otp,
                    &start.principal,
                    start.claim_token.as_deref().unwrap_or_default(),
                    presenter,
                )
                .await
                .map(Continuation::Email)
                .map_err(email_registration_refusal)?,
            None => {
                return Err(sid_infra::grpc_error::refuse::invalid_field(
                    "start",
                    "names the registration ceremony to start",
                ));
            }
        };
        Ok(sid_proto::sid::v1::ClaimInstanceResponse {
            continuation: Some(continuation),
        })
    }

    /// The ZKPP server, or DEPENDENCY_UNAVAILABLE while its verification keys
    /// are still being generated.
    #[allow(clippy::result_large_err)]
    fn require_zkpp(&self) -> Result<Arc<ZkppOpaqueServer>, Status> {
        let guard = self.opaque_zkpp.load();
        match guard.as_ref() {
            Some(server) => Ok(Arc::clone(server)),
            None => Err(dependency_unavailable(
                "password proof verification keys",
                "key generation in progress",
            )),
        }
    }

    /// The password history evaluator interface, served as its own gRPC
    /// service, when the evaluator runs in this process; `None` when it is
    /// its own service. Nobody prepares at it over the network: this
    /// process's credential service prepares in process. An evaluator that
    /// takes Prepare from a remote credential service is a separate
    /// composition of
    /// [`PasswordHistoryEvaluatorImpl`](PasswordHistoryEvaluatorImpl)
    /// on an internal listener, with its own database and keys; this server
    /// never serves one.
    pub fn history_evaluator(&self) -> Option<PasswordHistoryEvaluatorImpl> {
        self.history_evaluation.clone().map(|evaluation| {
            PasswordHistoryEvaluatorImpl::new(evaluation, Arc::new(ClientListener))
        })
    }

    /// The credential authority whose cleanup settlements this service
    /// consumes: its own, when its evaluator runs separately; `None` when the
    /// evaluator runs in process and settles directly.
    pub fn cleanup_settlement_authority(&self) -> Option<String> {
        self.history_evaluation
            .is_none()
            .then(|| self.issuer.clone())
    }

    /// The history evaluator, when it runs in this process: the engine's
    /// enrollment compaction drops its fences too.
    pub fn history_evaluation(
        &self,
    ) -> Option<Arc<sid_authn::password_operation::HistoryEvaluation>> {
        self.history_evaluation.clone()
    }
}

#[tonic::async_trait]
impl AuthService for AuthServiceImpl {
    // ── OPAQUE Login ──

    #[tracing::instrument(skip_all, fields(rpc = "opaque_login_start"))]
    #[instrument(skip_all, fields(method = "opaque_login_start"))]
    async fn opaque_login_start(
        &self,
        request: Request<OpaqueLoginStartRequest>,
    ) -> Result<Response<OpaqueLoginStartResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        let client_ip = self.client_ip(&request)?;
        let req = request.into_inner();
        let started = sign_ins
            .password_start(&req.principal, &req.credential_request, client_ip)
            .await
            .map_err(sign_in_refusal)?;
        Ok(Response::new(OpaqueLoginStartResponse {
            credential_response: started.credential_response,
            login_id: Some(started.login_id.into()),
        }))
    }

    #[tracing::instrument(skip_all, fields(rpc = "opaque_login_finish"))]
    #[instrument(skip_all, fields(method = "opaque_login_finish"))]
    async fn opaque_login_finish(
        &self,
        request: Request<OpaqueLoginFinishRequest>,
    ) -> Result<Response<OpaqueLoginFinishResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Refused before the attempt is consumed.
        let client = self
            .page_client(request.metadata(), request.extensions().get())
            .await?;
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        let client_ip = self.client_ip(&request)?;
        let user_agent = extract_user_agent(request.metadata());
        let captcha_pass = extract_captcha_pass(request.metadata());
        let native = NativeProof::of(
            &request,
            client,
            self.public_origin(),
            "/sid.v1.authn.AuthService/OpaqueLoginFinish",
        )?;
        let req = request.into_inner();
        let login = sid_infra::authn::password_sign_in::login_id(req.login_id.as_ref())?;
        // The key is bound to this ceremony, checked before it is consumed.
        let native_key = self
            .native_ceremony_key(native.as_ref(), login.as_bytes())
            .await?;

        let FirstFactorSignedIn {
            signed_in,
            second_factors,
            enrollable_factors,
            browser_csrf,
        } = sign_ins
            .password_sign_in(
                self.oauth.login_policy(),
                &login,
                &req.credential_finalization,
                sid::sign_in::completions::Completer {
                    client,
                    client_ip,
                    context: AttemptContext {
                        captcha_pass: captcha_pass.as_deref(),
                        user_agent: user_agent.as_deref(),
                    },
                },
                native_key.as_deref(),
            )
            .await
            .map_err(sign_in_refusal)?;

        signed_in.respond(|session_id, expires_in| OpaqueLoginFinishResponse {
            session_id: Some(session_id.into()),
            expires_in,
            second_factors,
            enrollable_factors,
            browser_csrf,
        })
    }

    /// Renew a native session with one credential of its current generation
    /// and a fresh proof by its application key, or deliver again the
    /// generation a lost response of the same exchange carried.
    #[tracing::instrument(skip_all, fields(rpc = "refresh_native_session"))]
    async fn refresh_native_session(
        &self,
        request: Request<RefreshNativeSessionRequest>,
    ) -> Result<Response<RefreshNativeSessionResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // A browser renews by its cookie: it is refused here.
        let client = self.ceremony_client(request.metadata())?;
        let proof = NativeProof::of(
            &request,
            client,
            self.public_origin(),
            "/sid.v1.authn.AuthService/RefreshNativeSession",
        )?
        .ok_or_else(|| missing_field(PROOF_METADATA))?;
        let credential = super::native_session::single_value(request.metadata(), REFRESH_METADATA)?
            .ok_or_else(|| missing_field(REFRESH_METADATA))?;
        let req = request.into_inner();
        let exchange = sid_core::models::NativeExchange::from_bytes(&req.exchange)
            .ok_or_else(|| invalid_field("exchange", "must be 16 bytes"))?;
        sign_ins
            .refresh_native(
                self.oauth.dpop(),
                sid_authn::native_session::RefreshRequest {
                    proof: proof.proof(),
                    method: &proof.target().method,
                    url: &proof.target().uri,
                    credential: &credential,
                    exchange,
                },
            )
            .await
            .map_err(sign_in_refusal)?
            .respond(|session_id, expires_in| RefreshNativeSessionResponse {
                session_id: Some(session_id.into()),
                expires_in,
            })
    }

    // ── OPAQUE-ZKPP ──

    /// Start a registration: the operation is prepared for the new account
    /// (or as a decoy for a held identifier) and its OPAQUE request answered
    /// under the new password's own OPRF key. The proof arrives at finish.
    #[tracing::instrument(skip_all, fields(rpc = "opaque_zkpp_registration_start"))]
    #[instrument(skip_all, fields(method = "opaque_zkpp_registration_start"))]
    async fn opaque_zkpp_registration_start(
        &self,
        request: Request<OpaqueZkppRegistrationStartRequest>,
    ) -> Result<Response<OpaqueZkppRegistrationStartResponse>, Status> {
        let zkpp = self.require_zkpp()?;

        // An assigned account's first password, continued by its context.
        if let Some((enrollments, presented)) = self.presented_enrollment(&request).await? {
            let req = request.get_ref();
            return enrollments
                .password_start(
                    &self.registration,
                    &self.password_ops,
                    &zkpp,
                    &presented,
                    &req.principal,
                    req.registration_request.clone(),
                )
                .await
                .map(Response::new)
                .map_err(first_factor_refusal);
        }
        let enabled = self.feature_flags.is_registration_enabled().await;
        // The first password of a registration that confirmed its address.
        if let Some(presented) = self.continued_registration(&request).await? {
            let req = request.get_ref();
            return self
                .email_registrations
                .password_start(
                    &self.registration,
                    &self.password_ops,
                    &zkpp,
                    &presented,
                    &req.principal,
                    req.registration_request.clone(),
                    enabled,
                )
                .await
                .map(Response::new)
                .map_err(email_registration_refusal);
        }
        let req = request.into_inner();
        self.registration
            .start(
                &self.password_ops,
                &zkpp,
                &req.principal,
                req.claim_token.as_deref(),
                req.invite_code.as_deref(),
                req.registration_request,
                enabled,
            )
            .await
            .map(Response::new)
            .map_err(registration_refusal)
    }

    /// Finish a registration: verify the proof and the history over the
    /// final record, then commit the account, its first credential with the
    /// proof's evidence and its first history entry together. A held
    /// identifier's decoy operation is verified like any other and refused
    /// here, so the answer tells nothing that a real refusal would not.
    #[tracing::instrument(skip_all, fields(rpc = "opaque_zkpp_registration_finish"))]
    #[instrument(skip_all, fields(method = "opaque_zkpp_registration_finish"))]
    async fn opaque_zkpp_registration_finish(
        &self,
        request: Request<OpaqueZkppRegistrationFinishRequest>,
    ) -> Result<Response<OpaqueZkppRegistrationFinishResponse>, Status> {
        let zkpp = self.require_zkpp()?;

        let history_max_age_days = self.security_policy().password.history_max_age_days;
        if let Some((enrollments, presented)) = self.presented_enrollment(&request).await? {
            return enrollments
                .password_finish(
                    &self.registration,
                    &self.password_ops,
                    zkpp,
                    &presented,
                    request.get_ref().clone(),
                    history_max_age_days,
                )
                .await
                .map(Response::new)
                .map_err(first_factor_refusal);
        }
        let enabled = self.feature_flags.is_registration_enabled().await;
        if let Some(presented) = self.continued_registration(&request).await? {
            return self
                .email_registrations
                .password_finish(
                    &self.registration,
                    &self.password_ops,
                    zkpp,
                    &presented,
                    request.get_ref().clone(),
                    history_max_age_days,
                    enabled,
                )
                .await
                .map(Response::new)
                .map_err(email_registration_refusal);
        }
        self.registration
            .finish(
                &self.password_ops,
                zkpp,
                request.into_inner(),
                history_max_age_days,
                enabled,
            )
            .await
            .map(Response::new)
            .map_err(registration_refusal)
    }

    // ── Password Change (ZKPP) ──

    /// Prepare a change of the caller's own password: the operation with the
    /// owner's history domains, which the client evaluates and proves over.
    #[tracing::instrument(skip_all, fields(rpc = "password_change_challenge"))]
    #[instrument(skip_all, fields(method = "password_change_challenge"))]
    async fn password_change_challenge(
        &self,
        request: Request<PasswordChangeChallengeRequest>,
    ) -> Result<Response<PasswordChangeChallengeResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Auth first, feature check second
        let verified = self.caller_claims(&request).await?;
        let zkpp = self.require_zkpp()?;
        self.passwords(&sign_ins)
            .change_challenge(&zkpp, &verified.caller, request.into_inner())
            .await
            .map(Response::new)
            .map_err(password_refusal)
    }

    /// The OPAQUE start of the new password, under the operation's own OPRF
    /// key: the request the proof is bound to.
    #[tracing::instrument(skip_all, fields(rpc = "password_change_execute"))]
    #[instrument(skip_all, fields(method = "password_change_execute"))]
    async fn password_change_execute(
        &self,
        request: Request<PasswordChangeExecuteRequest>,
    ) -> Result<Response<PasswordChangeExecuteResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Auth first, feature check second
        let verified = self.caller_claims(&request).await?;
        let client_ip = self.client_ip(&request)?;
        let zkpp = self.require_zkpp()?;
        self.passwords(&sign_ins)
            .change_execute(&zkpp, &verified.caller, client_ip, request.into_inner())
            .await
            .map(Response::new)
            .map_err(password_refusal)
    }

    /// Finish the change: verify the proof and the history over the final
    /// record, then replace the password, its evidence and the owner's
    /// history in one write over the password that was read.
    #[tracing::instrument(skip_all, fields(rpc = "password_change_finish"))]
    #[instrument(skip_all, fields(method = "password_change_finish"))]
    async fn password_change_finish(
        &self,
        request: Request<PasswordChangeFinishRequest>,
    ) -> Result<Response<()>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Auth first, feature check second
        let verified = self.caller_claims(&request).await?;
        let zkpp = self.require_zkpp()?;
        self.passwords(&sign_ins)
            .change_finish(zkpp, &verified.caller, request.into_inner())
            .await
            .map(Response::new)
            .map_err(password_refusal)
    }

    /// How long, by this server's clock, the caller's session may still
    /// change its password without the current password.
    #[instrument(skip_all, fields(method = "get_password_change_requirement"))]
    async fn get_password_change_requirement(
        &self,
        request: Request<()>,
    ) -> Result<Response<prost_types::Duration>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let verified = self.caller_claims(&request).await?;
        self.passwords(&sign_ins)
            .change_requirement(&verified.caller)
            .await
            .map(Response::new)
            .map_err(password_refusal)
    }

    // ── Deferred ZK Proof ──

    #[tracing::instrument(skip_all, fields(rpc = "submit_deferred_zk_proof"))]
    #[instrument(skip_all, fields(method = "submit_deferred_zk_proof"))]
    /// A stored credential never changes to policy-verified: a proof proves
    /// the registration it is bound to, so verified status comes only with a
    /// new password registration carrying its proof.
    async fn submit_deferred_zk_proof(
        &self,
        _request: Request<SubmitDeferredZkProofRequest>,
    ) -> Result<Response<SubmitDeferredZkProofResponse>, Status> {
        Err(ApiError::new(
            ErrorReason::InvalidState,
            "a policy proof is accepted only with a new password registration",
        )
        .with_precondition(
            "POLICY_PROOF",
            "credential",
            "proved only together with a new password registration",
        )
        .into())
    }

    // ── WebAuthn ──

    #[tracing::instrument(skip_all, fields(rpc = "web_authn_registration_start"))]
    #[instrument(skip_all, fields(method = "web_authn_registration_start"))]
    async fn web_authn_registration_start(
        &self,
        request: Request<WebAuthnRegistrationStartRequest>,
    ) -> Result<Response<WebAuthnRegistrationStartResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // A step of a pending sign-in that owes the passkey, as the guard
        // admitted it: only the live pending context the call proves, never
        // a completed or other one.
        if request.extensions().get::<SignInStepCall>().is_some() {
            let pending = self.pending_registration_context(&request).await?.0;
            return self
                .passkeys
                .pending_registration_start(&sign_ins, self.oauth.login_policy(), &pending)
                .await
                .map(Response::new)
                .map_err(passkey_refusal);
        }
        // The account's own caller the guard admitted (its session's cookie
        // or its token), never a client-sent profile_id.
        let caller = self.caller(&request).await?;
        self.passkeys
            .registration_start(&sign_ins, self.oauth.login_policy(), &caller)
            .await
            .map(Response::new)
            .map_err(passkey_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "web_authn_registration_finish"))]
    #[instrument(skip_all, fields(method = "web_authn_registration_finish"))]
    async fn web_authn_registration_finish(
        &self,
        request: Request<WebAuthnRegistrationFinishRequest>,
    ) -> Result<Response<WebAuthnRegistrationFinishResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // A step of a pending sign-in: the registration that leaves nothing
        // owed completes it, delivered as a second-factor completion is.
        if request.extensions().get::<SignInStepCall>().is_some() {
            let (caller, native_key) = match self
                .second_factor_request(
                    &request,
                    "/sid.v1.authn.AuthService/WebAuthnRegistrationFinish",
                )
                .await?
            {
                Ok(verifying) => verifying,
                // This operation's completion installed the session's cookie
                // before its body was lost: its result again, no effect.
                Err(installed) => {
                    let expires_in = sign_ins
                        .current_sign_in(self.oauth.login_policy(), &installed)
                        .await
                        .map_err(sign_in_refusal)?;
                    return Ok(Response::new(WebAuthnRegistrationFinishResponse {
                        credential_id: None,
                        session_id: Some(installed.id.into()),
                        expires_in: Some(expires_in),
                    }));
                }
            };
            let (pending, client) = match caller {
                FactorCaller::Pending(pending, client) => (pending, client),
                // A lost answer: the same session, delivered again; the
                // passkey is not registered twice.
                FactorCaller::Completed(completed) => {
                    let signed_in = sign_ins
                        .redeliver_second_factor(self.oauth.login_policy(), &completed)
                        .await
                        .map_err(sign_in_refusal)?
                        .ok_or_else(session_ended)?;
                    return signed_in.respond(|session_id, expires_in| {
                        WebAuthnRegistrationFinishResponse {
                            credential_id: None,
                            session_id: Some(session_id.into()),
                            expires_in: Some(expires_in),
                        }
                    });
                }
                FactorCaller::StepUp(_) => return Err(session_ended()),
            };
            let (answer, signed_in) = self
                .passkeys
                .pending_registration_finish(
                    &sign_ins,
                    self.oauth.login_policy(),
                    pending,
                    client,
                    native_key.as_deref(),
                    request.into_inner(),
                )
                .await
                .map_err(passkey_refusal)?;
            return signed_in.respond(|_, _| answer);
        }
        // The account's own caller the guard admitted (its session's cookie
        // or its token), never a client-sent profile_id.
        let caller = self.caller(&request).await?;
        self.passkeys
            .registration_finish(
                &sign_ins,
                self.oauth.login_policy(),
                &caller,
                request.into_inner(),
            )
            .await
            .map(Response::new)
            .map_err(passkey_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "web_authn_authentication_start"))]
    #[instrument(skip_all, fields(method = "web_authn_authentication_start"))]
    async fn web_authn_authentication_start(
        &self,
        request: Request<WebAuthnAuthenticationStartRequest>,
    ) -> Result<Response<WebAuthnAuthenticationStartResponse>, Status> {
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        self.passkeys
            .authentication_start(request.into_inner())
            .await
            .map(Response::new)
            .map_err(passkey_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "web_authn_authentication_finish"))]
    #[instrument(skip_all, fields(method = "web_authn_authentication_finish"))]
    async fn web_authn_authentication_finish(
        &self,
        request: Request<WebAuthnAuthenticationFinishRequest>,
    ) -> Result<Response<WebAuthnAuthenticationFinishResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Refused before the ceremony is consumed.
        let client = self
            .page_client(request.metadata(), request.extensions().get())
            .await?;
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        let client_ip = self.client_ip(&request)?;
        let user_agent = extract_user_agent(request.metadata());
        let captcha_pass = extract_captcha_pass(request.metadata());
        let native = NativeProof::of(
            &request,
            client,
            self.public_origin(),
            "/sid.v1.authn.AuthService/WebAuthnAuthenticationFinish",
        )?;
        let req = request.into_inner();
        let assertion = sid::passkey::Assertion::parse(&req.credential).map_err(passkey_refusal)?;
        // The key is bound to the ceremony the assertion answers, checked
        // before that ceremony is consumed.
        let ceremony = assertion.ceremony().map_err(passkey_refusal)?;
        let native_key = self
            .native_ceremony_key(native.as_ref(), ceremony.as_bytes())
            .await?;
        let FirstFactorSignedIn {
            signed_in,
            second_factors,
            enrollable_factors,
            browser_csrf,
        } = self
            .passkeys
            .authentication_finish(
                &sign_ins,
                self.oauth.login_policy(),
                assertion,
                client,
                client_ip,
                AttemptContext {
                    captcha_pass: captcha_pass.as_deref(),
                    user_agent: user_agent.as_deref(),
                },
                native_key.as_deref(),
            )
            .await
            .map_err(passkey_refusal)?;
        signed_in.respond(
            |session_id, expires_in| WebAuthnAuthenticationFinishResponse {
                session_id: Some(session_id.into()),
                expires_in,
                second_factors,
                enrollable_factors,
                browser_csrf,
            },
        )
    }

    // ── OAuth2 ──

    #[instrument(skip_all, fields(method = "get_sign_in_context"))]
    async fn get_sign_in_context(
        &self,
        request: Request<GetSignInContextRequest>,
    ) -> Result<Response<SignInContext>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let addressed = request
            .extensions()
            .get::<sid_authn::issuer::AddressedIssuer>()
            .cloned();
        let page = self.browser_page_session(&request).await?;
        let offered = page.is_some();
        let (live, pending) = match page {
            Some(PageSession::Live(session)) => (Some(session), None),
            Some(PageSession::Pending(session)) => (None, Some(session)),
            None => (None, None),
        };
        let continuation = &request.get_ref().continuation;
        let mut context = self
            .sign_in_context(request.metadata(), continuation, addressed.as_ref(), live)
            .await?;
        // The pending admitted sign-in the cookie names, offered only for the
        // continuation it returns to.
        if let Some(pending) = pending {
            let client_id = authorization_client(continuation);
            context.pending_sign_in = sign_ins
                .admitted_offer(
                    self.oauth.login_policy(),
                    &pending,
                    continuation,
                    client_id.as_deref(),
                )
                .await
                .map_err(sign_in_refusal)?;
        }
        let mut response = Response::new(context);
        if offered {
            // An answer that may carry the session's or the pending
            // sign-in's CSRF token: no cache keeps it.
            response.metadata_mut().insert(
                "cache-control",
                tonic::metadata::MetadataValue::from_static("no-store"),
            );
        }
        Ok(response)
    }

    #[tracing::instrument(skip_all, fields(rpc = "o_auth2_authorize"))]
    #[instrument(skip_all, fields(method = "o_auth2_authorize"))]
    async fn o_auth2_authorize(
        &self,
        request: Request<OAuth2AuthorizeRequest>,
    ) -> Result<Response<OAuth2AuthorizeResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let (client, issuer) = self
            .authorize_client(request.get_ref(), request.extensions().get())
            .await?;

        // The bearer token names the session; the code carries that session's
        // authentication.
        let verified = self.caller_claims(&request).await?;
        self.oauth
            .authorize_session(&sign_ins, &verified, &client, &issuer, request.into_inner())
            .await
            .map(Response::new)
            .map_err(authorization_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "o_auth2_token"))]
    #[instrument(skip_all, fields(method = "o_auth2_token"))]
    async fn o_auth2_token(
        &self,
        request: Request<OAuth2TokenRequest>,
    ) -> Result<Response<OAuth2TokenResponse>, Status> {
        sid_infra::authn::provider::names_addressed_issuer(
            request.extensions(),
            &request.get_ref().issuer_handle,
        )?;
        // The request a DPoP proof must name: as received, over REST or gRPC.
        let proof_target = sid_infra::authn::resource::request_target(
            &request,
            &self.public_origin,
            OAUTH2_TOKEN_RPC,
        );
        self.token_received_as(request, proof_target).await
    }

    #[tracing::instrument(skip_all, fields(rpc = "o_auth2_introspect"))]
    #[instrument(skip_all, fields(method = "o_auth2_introspect"))]
    async fn o_auth2_introspect(
        &self,
        request: Request<OAuth2IntrospectRequest>,
    ) -> Result<Response<OAuth2IntrospectResponse>, Status> {
        let client_ip = self.client_ip(&request)?;
        let (metadata, _, req) = request.into_parts();
        self.oauth
            .introspect(&req, authorization(&metadata), client_ip)
            .await
            .map(Response::new)
            .map_err(oauth_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "o_auth2_revoke"))]
    #[instrument(skip_all, fields(method = "o_auth2_revoke"))]
    async fn o_auth2_revoke(
        &self,
        request: Request<OAuth2RevokeRequest>,
    ) -> Result<Response<OAuth2RevokeResponse>, Status> {
        let (metadata, _, req) = request.into_parts();
        self.oauth
            .revoke(&req, authorization(&metadata))
            .await
            .map(|()| Response::new(OAuth2RevokeResponse {}))
            .map_err(oauth_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "report_application_session"))]
    #[instrument(skip_all, fields(method = "report_application_session"))]
    async fn report_application_session(
        &self,
        request: Request<ReportApplicationSessionRequest>,
    ) -> Result<Response<()>, Status> {
        let (metadata, _, req) = request.into_parts();
        let outcome = self
            .oauth
            .report_application_session(&req, authorization(&metadata))
            .await
            .map_err(oauth_refusal)?;
        sid_infra::oauth_http::report_outcome(outcome).map(Response::new)
    }

    // ── Magic Link (passwordless) ──

    #[tracing::instrument(skip_all, fields(rpc = "request_magic_link"))]
    #[instrument(skip_all, fields(method = "request_magic_link"))]
    async fn request_magic_link(
        &self,
        request: Request<RequestMagicLinkRequest>,
    ) -> Result<Response<RequestMagicLinkResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let magic_link = self.require_magic_links()?;
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        let pages = self
            .action_pages
            .as_ref()
            .ok_or_else(|| not_configured("magic links"))?;
        let message = request.get_ref();
        let selected = self
            .selected_application(
                request.extensions().get(),
                &message.client_id,
                &message.continuation,
            )
            .await?;
        // Decided before the principal is looked up: the answer says nothing
        // about the account.
        let page = pages
            .select(
                PagePurpose::MagicLink,
                selected.as_ref().map(SelectedApplication::selection),
            )
            .await
            .map_err(page_refusal)?;
        self.email_sign_in(&sign_ins)
            .request_link(magic_link, &message.principal, page)
            .await
            .map(Response::new)
            .map_err(email_sign_in_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "verify_magic_link"))]
    #[instrument(skip_all, fields(method = "verify_magic_link"))]
    async fn verify_magic_link(
        &self,
        request: Request<VerifyMagicLinkRequest>,
    ) -> Result<Response<VerifyMagicLinkResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let magic_link = self.require_magic_links()?;
        // Refused before the link is consumed.
        let client = self
            .page_client(request.metadata(), request.extensions().get())
            .await?;
        if self.page_drops_session(request.metadata()).await? {
            return Err(page_refusal(PageError::NotRegistered(
                PagePurpose::MagicLink,
            )));
        }
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        let client_ip = self.client_ip(&request)?;
        let user_agent = extract_user_agent(request.metadata());
        let captcha_pass = extract_captcha_pass(request.metadata());
        let attempt = sid::email_sign_in::Attempt {
            client,
            client_ip,
            context: AttemptContext {
                captcha_pass: captcha_pass.as_deref(),
                user_agent: user_agent.as_deref(),
            },
        };
        self.email_sign_in(&sign_ins)
            .verify_link(magic_link, attempt, request.into_inner())
            .await
            .map_err(email_sign_in_refusal)?
            .respond(|session_id, expires_in| VerifyMagicLinkResponse {
                session_id: Some(session_id.into()),
                // A provisional session lasts minutes.
                expires_in: expires_in as i32,
            })
    }

    // ── Session Validation ──

    #[tracing::instrument(skip_all, fields(rpc = "validate_session"))]
    #[instrument(skip_all, fields(method = "validate_session"))]
    async fn validate_session(
        &self,
        request: Request<ValidateSessionRequest>,
    ) -> Result<Response<ValidateSessionResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let caller = self.caller(&request).await?;
        let session_id = wire_id(request.get_ref().session_id.as_ref(), "session_id")?;
        sign_ins
            .validate_session(&caller, session_id)
            .await
            .map(Response::new)
            .map_err(sign_in_refusal)
    }

    /// The browser's installation session, which the access guard admitted
    /// from its cookie on an admitted page origin: the CSRF token its later
    /// calls echo, its end and whether its Profile administers now.
    #[instrument(skip_all, fields(method = "get_browser_session"))]
    async fn get_browser_session(
        &self,
        request: Request<()>,
    ) -> Result<Response<sid_proto::sid::v1::authn::BrowserSession>, Status> {
        use sid_infra::grpc_error::IntoStatus;
        let unauthenticated = || sid_authn::caller::CallerError::Unauthenticated.into_status();
        let browser = sid_infra::authn::access::browser_caller(request.extensions())
            .ok_or_else(unauthenticated)?;
        let csrf = browser
            .session
            .browser_csrf
            .as_ref()
            .ok_or_else(unauthenticated)?;
        let expires_at = browser.session.expires_at;
        let mut response = Response::new(sid_proto::sid::v1::authn::BrowserSession {
            csrf_token: sid_authn::browser_session::BrowserCsrf::encode(csrf),
            expires_at: Some(prost_types::Timestamp {
                seconds: expires_at.as_second(),
                nanos: expires_at.subsec_nanosecond(),
            }),
            administrator: browser.caller.is_admin(),
        });
        // The answer carries the session's CSRF token: no cache keeps it.
        response.metadata_mut().insert(
            "cache-control",
            tonic::metadata::MetadataValue::from_static("no-store"),
        );
        Ok(response)
    }

    #[tracing::instrument(skip_all, fields(rpc = "end_browser_session"))]
    async fn end_browser_session(&self, request: Request<()>) -> Result<Response<()>, Status> {
        use sid_infra::grpc_error::IntoStatus;
        let sign_ins = self.sign_ins_of(&request);
        // The access guard admitted the browser's session with its CSRF token
        // from an admitted origin; without one there is nothing to end.
        let browser = sid_infra::authn::access::browser_caller(request.extensions())
            .ok_or_else(|| sid_authn::caller::CallerError::Unauthenticated.into_status())?;
        let session_id = browser.session.id;
        // Tokens stop in every process, refresh tokens are revoked and the
        // session is deleted; its client logout and revoked event commit with
        // the deletion.
        self.cascade
            .revoke_session(
                session_id,
                sid_core::models::RevocationReason::UserRequested,
                &browser.caller.profile_id.to_string(),
                "session.end_browser",
                sid_core::models::MutationPurpose::IssuedCredential,
            )
            .await
            .map_err(|e| sid_infra::grpc_error::refuse::internal("end the browser session", e))?;
        tracing::info!(%session_id, "browser session ended");
        let mut response = Response::new(());
        // The cookie that named the ended session is cleared with the
        // attributes that set it.
        let clear =
            sign_ins.cookie().clear().parse().map_err(|e| {
                sid_infra::grpc_error::refuse::internal("clear the session cookie", e)
            })?;
        response.metadata_mut().insert("set-cookie", clear);
        response.metadata_mut().insert(
            "cache-control",
            tonic::metadata::MetadataValue::from_static("no-store"),
        );
        Ok(response)
    }

    // ── Unified Login Flow ──

    #[tracing::instrument(skip_all, fields(rpc = "resolve_principal"))]
    #[instrument(skip_all, fields(method = "resolve_principal"))]
    async fn resolve_principal(
        &self,
        request: Request<ResolvePrincipalRequest>,
    ) -> Result<Response<ResolvePrincipalResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let req = request.into_inner();
        if req.principal.trim().is_empty() {
            return Err(missing_field("principal"));
        }
        sign_ins
            .sign_in_methods(&req.principal, self.magic_link.is_some())
            .map(Response::new)
            .map_err(sign_in_refusal)
    }

    // ── Device Authorization Grant (RFC 8628) ──

    #[tracing::instrument(skip_all, fields(rpc = "start_device_authorization"))]
    #[instrument(skip_all, fields(method = "start_device_authorization"))]
    async fn start_device_authorization(
        &self,
        request: Request<DeviceAuthorizationRequest>,
    ) -> Result<Response<DeviceAuthorizationResponse>, Status> {
        let (metadata, _, req) = request.into_parts();
        self.oauth
            .start_device_authorization(&req, authorization(&metadata))
            .await
            .map(Response::new)
            .map_err(oauth_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "submit_device_user_code"))]
    #[instrument(skip_all, fields(method = "submit_device_user_code"))]
    async fn submit_device_user_code(
        &self,
        request: Request<SubmitDeviceUserCodeRequest>,
    ) -> Result<Response<SubmitDeviceUserCodeResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let verified = self.caller_claims(&request).await?;
        self.oauth
            .submit_device_user_code(&sign_ins, &verified, request.into_inner())
            .await
            .map(Response::new)
            .map_err(device_approval_refusal)
    }

    // ── Legacy Password Migration ──

    #[tracing::instrument(skip_all, fields(rpc = "legacy_migrate_start"))]
    #[instrument(skip_all, fields(method = "legacy_migrate_start"))]
    async fn legacy_migrate_start(
        &self,
        request: Request<LegacyMigrateStartRequest>,
    ) -> Result<Response<LegacyMigrateStartResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        let client_ip = self.client_ip(&request)?;
        self.imported_passwords
            .start(&sign_ins, client_ip, request.into_inner())
            .await
            .map(Response::new)
            .map_err(password_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "legacy_migrate_finish"))]
    #[instrument(skip_all, fields(method = "legacy_migrate_finish"))]
    async fn legacy_migrate_finish(
        &self,
        request: Request<LegacyMigrateFinishRequest>,
    ) -> Result<Response<LegacyMigrateFinishResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Refused before the migration is consumed.
        let client = self
            .page_client(request.metadata(), request.extensions().get())
            .await?;
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        let client_ip = self.client_ip(&request)?;
        let user_agent = extract_user_agent(request.metadata());
        let captcha_pass = extract_captcha_pass(request.metadata());
        let FirstFactorSignedIn {
            signed_in,
            second_factors,
            enrollable_factors,
            browser_csrf,
        } = self
            .imported_passwords
            .finish(
                &sign_ins,
                self.oauth.login_policy(),
                client,
                client_ip,
                AttemptContext {
                    captcha_pass: captcha_pass.as_deref(),
                    user_agent: user_agent.as_deref(),
                },
                request.into_inner(),
            )
            .await
            .map_err(password_refusal)?;
        signed_in.respond(|session_id, expires_in| LegacyMigrateFinishResponse {
            session_id: Some(session_id.into()),
            expires_in,
            second_factors,
            enrollable_factors,
            browser_csrf,
        })
    }

    #[instrument(skip_all, fields(method = "get_zkpp_policy"))]
    async fn get_zkpp_policy(
        &self,
        _request: Request<GetZkppPolicyRequest>,
    ) -> Result<Response<GetZkppPolicyResponse>, Status> {
        let zkpp = self.require_zkpp()?;
        let config = zkpp.config();
        let policy = sid_pake_core::types::CE_DEFAULT_POLICY;

        Ok(Response::new(GetZkppPolicyResponse {
            policy_version: config.policy_version,
            min_length: policy.min_length,
            min_uppercase: policy.min_upper,
            min_lowercase: policy.min_lower,
            min_digit: policy.min_digit,
            min_symbol: policy.min_symbol,
        }))
    }

    // ── MFA: TOTP ──

    async fn start_totp_enrollment(
        &self,
        request: Request<StartTotpEnrollmentRequest>,
    ) -> Result<Response<TotpEnrollmentChallenge>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let enroller = self.enroller(&request).await?;
        self.second_factors
            .totp_enrollment_start(&sign_ins, self.oauth.login_policy(), &enroller)
            .await
            .map(Response::new)
            .map_err(second_factor_refusal)
    }

    async fn finish_totp_enrollment(
        &self,
        request: Request<FinishTotpEnrollmentRequest>,
    ) -> Result<Response<FinishTotpEnrollmentResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let enroller = self.enroller(&request).await?;
        self.second_factors
            .totp_enrollment_finish(
                &sign_ins,
                self.oauth.login_policy(),
                &enroller,
                &request.into_inner().code,
            )
            .await
            .map(Response::new)
            .map_err(second_factor_refusal)
    }

    async fn verify_totp(
        &self,
        request: Request<VerifyTotpRequest>,
    ) -> Result<Response<MfaVerifyResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Step-up elevates the IdP session and answers with its new token: an
        // application's token never turns into one. A sign-in's pending
        // context is completed into its session instead.
        let (caller, native_key) = match self
            .second_factor_request(&request, "/sid.v1.authn.AuthService/VerifyTotp")
            .await
        {
            Ok(Ok(verifying)) => verifying,
            Ok(Err(signed_in)) => return self.already_signed_in(&signed_in, None).await,
            // A session's TOTP step-up that committed and stopped this token
            // before its response arrived: its result again, as CompleteStepUp
            // gives it, judging no code twice.
            Err(refused) => {
                use sid_infra::authn::ceremony::Deliver;
                let Some((session_id, completed)) = self.committed_token_step_up(&request).await?
                else {
                    return Err(refused);
                };
                let expires_in = sign_ins.access_token_lifetime().map_err(sign_in_refusal)?;
                let mut response = Response::new(MfaVerifyResponse {
                    verified: true,
                    session_id: Some(session_id.into()),
                    expires_in: Some(expires_in),
                    redirect_to: None,
                    remaining_codes: None,
                    enrollable_factors: Vec::new(),
                });
                completed.delivery.deliver(response.metadata_mut())?;
                return Ok(response);
            }
        };
        let client_ip = self.client_ip(&request)?;

        // A session's step-up by its TOTP is the one step-up CompleteStepUp
        // makes: the session's decay admits the method, the elevation and
        // its new token commit together, and the token it came with stops.
        if let FactorCaller::StepUp(session) = &caller {
            use sid_infra::authn::ceremony::Deliver;
            use sid_proto::sid::v1::{CompleteStepUpRequest, complete_step_up_request};
            let session_id = session.id;
            let verified = self.caller_claims(&request).await?;
            let completed = self
                .second_factors
                .step_up_complete(
                    &sign_ins,
                    sid::second_factor::StepUpCaller::Token(&verified),
                    CompleteStepUpRequest {
                        method: sid_proto::sid::v1::StepUpMethod::Totp as i32,
                        challenge_id: None,
                        proof: Some(complete_step_up_request::Proof::TotpCode(
                            request.into_inner().code,
                        )),
                    },
                    client_ip,
                )
                .await
                .map_err(second_factor_refusal)?;
            let expires_in = sign_ins.access_token_lifetime().map_err(sign_in_refusal)?;
            let mut response = Response::new(MfaVerifyResponse {
                verified: true,
                session_id: Some(session_id.into()),
                expires_in: Some(expires_in),
                redirect_to: None,
                remaining_codes: None,
                enrollable_factors: Vec::new(),
            });
            completed.delivery.deliver(response.metadata_mut())?;
            return Ok(response);
        }

        // A completed sign-in answers with the session's new credential; a
        // sign-in that still owes a passkey registration names it as the
        // next step and delivers nothing yet.
        match self
            .second_factors
            .verify_totp(
                &sign_ins,
                self.oauth.login_policy(),
                caller,
                client_ip,
                native_key.as_deref(),
                &request.into_inner().code,
            )
            .await
            .map_err(second_factor_refusal)?
        {
            PendingOutcome::SignedIn(signed_in) => {
                signed_in.respond(|session_id, expires_in| MfaVerifyResponse {
                    verified: true,
                    session_id: Some(session_id.into()),
                    expires_in: Some(expires_in),
                    redirect_to: None,
                    remaining_codes: None,
                    enrollable_factors: Vec::new(),
                })
            }
            PendingOutcome::RegisterPasskey => Ok(Response::new(register_passkey_next(None))),
        }
    }

    // ── MFA: SMS ──

    async fn verify_sms_mfa(
        &self,
        _request: Request<VerifySmsMfaRequest>,
    ) -> Result<Response<MfaVerifyResponse>, Status> {
        Err(not_in_this_build("sms_mfa"))
    }

    async fn resend_sms_mfa(
        &self,
        _request: Request<ResendSmsMfaRequest>,
    ) -> Result<Response<ResendSmsMfaResponse>, Status> {
        Err(not_in_this_build("sms_mfa"))
    }

    // ── MFA: Recovery codes ──

    async fn generate_recovery_codes(
        &self,
        request: Request<GenerateRecoveryCodesRequest>,
    ) -> Result<Response<GenerateRecoveryCodesResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let caller = self.caller_claims(&request).await?.caller;
        let (context, refused) = deferred_context(&request);
        deferred_second_factor(
            self.second_factors
                .generate_recovery_codes(
                    &sign_ins,
                    self.oauth.login_policy(),
                    &caller,
                    context,
                    request.get_ref(),
                )
                .await,
            refused,
        )
    }

    async fn verify_recovery_code(
        &self,
        request: Request<VerifyRecoveryCodeRequest>,
    ) -> Result<Response<MfaVerifyResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // As VerifyTotp: a sign-in's pending context is completed into its
        // session; an installation session has the code recorded.
        let (caller, native_key) = match self
            .second_factor_request(&request, "/sid.v1.authn.AuthService/VerifyRecoveryCode")
            .await?
        {
            Ok(verifying) => verifying,
            Err(signed_in) => return self.already_signed_in(&signed_in, None).await,
        };
        let client_ip = self.client_ip(&request)?;
        let spent = self
            .second_factors
            .verify_recovery_code(
                &sign_ins,
                self.oauth.login_policy(),
                caller,
                client_ip,
                native_key.as_deref(),
                &request.into_inner().code,
            )
            .await
            .map_err(second_factor_refusal)?;
        let remaining = spent.remaining;
        if spent.register_passkey {
            return Ok(Response::new(register_passkey_next(Some(remaining))));
        }
        match spent.signed_in {
            Some(signed_in) => signed_in.respond(|session_id, expires_in| MfaVerifyResponse {
                verified: true,
                session_id: Some(session_id.into()),
                expires_in: Some(expires_in),
                redirect_to: None,
                remaining_codes: Some(remaining),
                enrollable_factors: Vec::new(),
            }),
            None => Ok(Response::new(MfaVerifyResponse {
                verified: true,
                session_id: Some(spent.session_id.into()),
                expires_in: None,
                redirect_to: None,
                remaining_codes: Some(remaining),
                enrollable_factors: Vec::new(),
            })),
        }
    }

    // ── OTP ──

    #[instrument(skip_all, fields(method = "request_otp"))]
    async fn request_otp(
        &self,
        request: Request<RequestOtpRequest>,
    ) -> Result<Response<RequestOtpResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        self.email_sign_in(&sign_ins)
            .request_code(&self.otp, &request.into_inner().principal)
            .await
            .map(Response::new)
            .map_err(email_sign_in_refusal)
    }

    #[instrument(skip_all, fields(method = "verify_otp"))]
    async fn verify_otp(
        &self,
        request: Request<VerifyOtpRequest>,
    ) -> Result<Response<VerifyOtpResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Refused before the code is spent.
        let client = self
            .page_client(request.metadata(), request.extensions().get())
            .await?;
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        let client_ip = self.client_ip(&request)?;
        let user_agent = extract_user_agent(request.metadata());
        let captcha_pass = extract_captcha_pass(request.metadata());
        let attempt = sid::email_sign_in::Attempt {
            client,
            client_ip,
            context: AttemptContext {
                captcha_pass: captcha_pass.as_deref(),
                user_agent: user_agent.as_deref(),
            },
        };
        // A wrong code, and an address that routes nowhere, answer alike.
        let Some(signed_in) = self
            .email_sign_in(&sign_ins)
            .verify_code(&self.otp, attempt, request.into_inner())
            .await
            .map_err(email_sign_in_refusal)?
        else {
            return Ok(Response::new(VerifyOtpResponse::default()));
        };
        signed_in.respond(|session_id, expires_in| VerifyOtpResponse {
            verified: true,
            redirect_to: None,
            session_id: Some(session_id.into()),
            expires_in: Some(expires_in),
        })
    }

    #[instrument(skip_all, fields(method = "resend_otp"))]
    async fn resend_otp(
        &self,
        request: Request<ResendOtpRequest>,
    ) -> Result<Response<ResendOtpResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        self.email_sign_in(&sign_ins)
            .resend_code(&self.otp, request.into_inner().otp_session_id.as_ref())
            .await
            .map(Response::new)
            .map_err(email_sign_in_refusal)
    }

    async fn start_email_registration(
        &self,
        request: Request<StartEmailRegistrationRequest>,
    ) -> Result<Response<StartEmailRegistrationResponse>, Status> {
        let (metadata, _, req) = request.into_parts();
        self.admit_registration_page(&metadata).await?;
        let enabled = self.feature_flags.is_registration_enabled().await;
        self.email_registrations
            .start(
                &self.registration,
                &self.passkeys,
                &self.otp,
                sid_infra::authn::ceremony::page_origin(&metadata),
                &req.principal,
                req.claim_token.as_deref(),
                req.invite_code.as_deref(),
                enabled,
            )
            .await
            .map(Response::new)
            .map_err(email_registration_refusal)
    }

    async fn resend_email_registration(
        &self,
        request: Request<ResendEmailRegistrationRequest>,
    ) -> Result<Response<ResendEmailRegistrationResponse>, Status> {
        let enabled = self.feature_flags.is_registration_enabled().await;
        self.email_registrations
            .resend(
                &self.registration,
                &self.otp,
                request.into_inner().otp_session_id.as_ref(),
                enabled,
            )
            .await
            .map(Response::new)
            .map_err(email_registration_refusal)
    }

    async fn verify_email_registration(
        &self,
        request: Request<VerifyEmailRegistrationRequest>,
    ) -> Result<Response<VerifyEmailRegistrationResponse>, Status> {
        // Refused before the code is spent.
        let client = self
            .page_client(request.metadata(), request.extensions().get())
            .await?;
        self.admit_registration_page(request.metadata()).await?;
        let sign_ins = self.sign_ins_of(&request);
        let enabled = self.feature_flags.is_registration_enabled().await;
        let req = request.into_inner();
        let opened = self
            .email_registrations
            .verify(
                &self.registration,
                &self.otp,
                req.otp_session_id.as_ref(),
                &req.code,
                client,
                enabled,
            )
            .await
            .map_err(email_registration_refusal)?;
        let mut response = Response::new(VerifyEmailRegistrationResponse {
            expires_in: opened.expires_in,
            browser_csrf: opened.csrf,
        });
        // The context goes where its client keeps credentials, never into
        // the body: a browser's HttpOnly cookie, a native client's
        // `authorization` response metadata.
        let (name, value) = match client {
            CeremonyClient::Browser => (
                "set-cookie",
                Self::registration_cookie(&sign_ins).set(&opened.secret, opened.expires_in),
            ),
            CeremonyClient::Native => (
                "authorization",
                format!("Bearer {}", opened.secret.encode().as_str()),
            ),
        };
        let value = value
            .parse()
            .map_err(|e| internal("deliver the registration context", e))?;
        response.metadata_mut().insert(name, value);
        Ok(response)
    }

    async fn passkey_registration_start(
        &self,
        request: Request<PasskeyRegistrationStartRequest>,
    ) -> Result<Response<PasskeyRegistrationStartResponse>, Status> {
        let enabled = self.feature_flags.is_registration_enabled().await;
        let presented = self.presented_registration(&request).await?;
        self.email_registrations
            .passkey_start(&self.registration, &self.passkeys, &presented, enabled)
            .await
            .map(Response::new)
            .map_err(email_registration_refusal)
    }

    async fn passkey_registration_finish(
        &self,
        request: Request<PasskeyRegistrationFinishRequest>,
    ) -> Result<Response<PasskeyRegistrationFinishResponse>, Status> {
        let enabled = self.feature_flags.is_registration_enabled().await;
        let presented = self.presented_registration(&request).await?;
        let req = request.get_ref();
        self.email_registrations
            .passkey_finish(
                &self.registration,
                &self.passkeys,
                &presented,
                &req.credential,
                req.label.clone(),
                enabled,
            )
            .await
            .map(Response::new)
            .map_err(email_registration_refusal)
    }

    // ── Email/Phone verification ──

    async fn resend_email_verification(
        &self,
        _request: Request<ResendEmailVerificationRequest>,
    ) -> Result<Response<ResendEmailVerificationResponse>, Status> {
        Err(not_in_this_build("email_verification"))
    }

    async fn verify_phone(
        &self,
        _request: Request<VerifyPhoneRequest>,
    ) -> Result<Response<VerifyPhoneResponse>, Status> {
        Err(not_in_this_build("phone_verification"))
    }

    async fn resend_phone_verification(
        &self,
        _request: Request<ResendPhoneVerificationRequest>,
    ) -> Result<Response<ResendPhoneVerificationResponse>, Status> {
        Err(not_in_this_build("phone_verification"))
    }

    // ── IdP linking ──

    async fn confirm_idp_link(
        &self,
        _request: Request<ConfirmIdpLinkRequest>,
    ) -> Result<Response<ConfirmIdpLinkResponse>, Status> {
        Err(not_in_this_build("idp_linking"))
    }

    // ── Organization selection ──

    async fn list_user_organizations(
        &self,
        _request: Request<ListUserOrganizationsRequest>,
    ) -> Result<Response<ListUserOrganizationsResponse>, Status> {
        Err(not_in_this_build("organization_selection"))
    }

    async fn select_organization(
        &self,
        _request: Request<SelectOrganizationRequest>,
    ) -> Result<Response<SelectOrganizationResponse>, Status> {
        Err(not_in_this_build("organization_selection"))
    }

    // ── Terms of service ──

    async fn get_terms(
        &self,
        _request: Request<GetTermsRequest>,
    ) -> Result<Response<GetTermsResponse>, Status> {
        Err(not_in_this_build("terms_acceptance"))
    }

    async fn accept_terms(
        &self,
        _request: Request<AcceptTermsRequest>,
    ) -> Result<Response<AcceptTermsResponse>, Status> {
        Err(not_in_this_build("terms_acceptance"))
    }

    // ── CIBA ──

    async fn approve_ciba(
        &self,
        _request: Request<ApproveCibaRequest>,
    ) -> Result<Response<CibaConsentResponse>, Status> {
        Err(not_in_this_build("ciba"))
    }

    async fn deny_ciba(
        &self,
        _request: Request<DenyCibaRequest>,
    ) -> Result<Response<CibaConsentResponse>, Status> {
        Err(not_in_this_build("ciba"))
    }

    // ── Captcha ──

    async fn verify_captcha(
        &self,
        request: Request<VerifyCaptchaRequest>,
    ) -> Result<Response<VerifyCaptchaResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let remote_ip = self.client_ip(&request)?;
        let req = request.into_inner();
        let bypass_token = sign_ins
            .solve_captcha(&req.challenge_id, &req.token, remote_ip)
            .await
            .map_err(IntoStatus::into_status)?;
        Ok(Response::new(VerifyCaptchaResponse {
            verified: true,
            redirect_to: None,
            bypass_token,
        }))
    }

    // ── Dynamic prompts ──

    async fn get_dynamic_prompt(
        &self,
        _request: Request<GetDynamicPromptRequest>,
    ) -> Result<Response<DynamicPrompt>, Status> {
        Err(not_in_this_build("dynamic_prompts"))
    }

    async fn submit_dynamic_prompt(
        &self,
        _request: Request<SubmitDynamicPromptRequest>,
    ) -> Result<Response<SubmitDynamicPromptResponse>, Status> {
        Err(not_in_this_build("dynamic_prompts"))
    }

    // ── Generic step-up (D006: Pattern D — 2-phase) ──

    async fn request_step_up(
        &self,
        request: Request<RequestStepUpRequest>,
    ) -> Result<Response<StepUpChallenge>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        if request.metadata().get("authorization").is_none() {
            // The sign-in page steps its own live session up by its cookie,
            // or completes its pending admitted sign-in the same way: the
            // methods and passkey challenge are that context's own.
            let session = match self.browser_step_up_session(&request).await? {
                BrowserStepUp::Live(session) | BrowserStepUp::Pending(session) => session,
                BrowserStepUp::Completed { .. } | BrowserStepUp::Installed(_) => {
                    return Err(session_ended());
                }
            };
            return self
                .second_factors
                .step_up_request(
                    &sign_ins,
                    sid::second_factor::StepUpCaller::Browser(session),
                    request.into_inner().method,
                )
                .await
                .map(Response::new)
                .map_err(second_factor_refusal);
        }
        // A native pending sign-in continuing by its own step-up: its methods
        // and passkey challenge are that context's own.
        if let Some((caller, _)) = self
            .native_step_up_pending(&request, "/sid.v1.authn.AuthService/RequestStepUp")
            .await?
        {
            let FactorCaller::Pending(pending, _) = caller else {
                return Err(session_ended());
            };
            return self
                .second_factors
                .step_up_request(
                    &sign_ins,
                    sid::second_factor::StepUpCaller::Browser(Box::new(pending)),
                    request.into_inner().method,
                )
                .await
                .map(Response::new)
                .map_err(second_factor_refusal);
        }
        let verified = self.caller_claims(&request).await?;
        self.second_factors
            .step_up_request(
                &sign_ins,
                sid::second_factor::StepUpCaller::Token(&verified),
                request.into_inner().method,
            )
            .await
            .map(Response::new)
            .map_err(second_factor_refusal)
    }

    async fn complete_step_up(
        &self,
        request: Request<CompleteStepUpRequest>,
    ) -> Result<Response<CompleteStepUpResponse>, Status> {
        use sid_infra::authn::ceremony::Deliver;
        let sign_ins = self.sign_ins_of(&request);
        let respond = |completed: sid::second_factor::StepUpCompleted| {
            let mut response = Response::new(completed.response);
            completed.delivery.deliver(response.metadata_mut())?;
            Ok(response)
        };
        if request.metadata().get("authorization").is_none() {
            let completed = match self.browser_step_up_session(&request).await? {
                BrowserStepUp::Live(session) => {
                    let client_ip = self.client_ip(&request)?;
                    self.second_factors
                        .step_up_complete(
                            &sign_ins,
                            sid::second_factor::StepUpCaller::Browser(session),
                            request.into_inner(),
                            client_ip,
                        )
                        .await
                        .map_err(second_factor_refusal)?
                }
                BrowserStepUp::Pending(pending) => {
                    let client_ip = self.client_ip(&request)?;
                    self.second_factors
                        .pending_step_up_complete(
                            &sign_ins,
                            self.oauth.login_policy(),
                            *pending,
                            (CeremonyClient::Browser, None),
                            request.into_inner(),
                            client_ip,
                        )
                        .await
                        .map_err(second_factor_refusal)?
                }
                // The cookie of a step-up, or of a pending sign-in's
                // completion, that committed before its response was lost:
                // the same new cookie again, nothing judged twice.
                BrowserStepUp::Completed { secret, csrf } => match self
                    .second_factors
                    .browser_step_up_redeliver(&sign_ins, &secret, &csrf)
                    .await
                    .map_err(second_factor_refusal)?
                {
                    Some(completed) => completed,
                    None => self
                        .second_factors
                        .pending_step_up_redeliver(
                            &sign_ins,
                            self.oauth.login_policy(),
                            &sid_authn::second_factor::pending::CompletedContext::Browser {
                                secret,
                                csrf,
                            },
                        )
                        .await
                        .map_err(second_factor_refusal)?,
                },
                // The session that completion installed, its cookie already
                // set: its result again, checked as it stands now, with no
                // cookie and no effect.
                BrowserStepUp::Installed(session) => {
                    sign_ins
                        .current_sign_in(self.oauth.login_policy(), &session)
                        .await
                        .map_err(sign_in_refusal)?;
                    return Ok(Response::new(CompleteStepUpResponse {
                        acr: session
                            .assurance_at(jiff::Timestamp::now())
                            .acr_value()
                            .to_string(),
                        amr: session.amr.clone(),
                    }));
                }
            };
            return respond(completed);
        }
        // A native pending sign-in continuing by its own step-up completes
        // into its session, delivered as its second factor would be; a
        // completed one receives that result again.
        if let Some((caller, native_key)) = self
            .native_step_up_pending(&request, "/sid.v1.authn.AuthService/CompleteStepUp")
            .await?
        {
            let completed = match caller {
                FactorCaller::Pending(pending, client) => {
                    let client_ip = self.client_ip(&request)?;
                    self.second_factors
                        .pending_step_up_complete(
                            &sign_ins,
                            self.oauth.login_policy(),
                            pending,
                            (client, native_key.as_deref()),
                            request.into_inner(),
                            client_ip,
                        )
                        .await
                        .map_err(second_factor_refusal)?
                }
                FactorCaller::Completed(completed) => self
                    .second_factors
                    .pending_step_up_redeliver(&sign_ins, self.oauth.login_policy(), &completed)
                    .await
                    .map_err(second_factor_refusal)?,
                FactorCaller::StepUp(_) => return Err(session_ended()),
            };
            return respond(completed);
        }
        let verified = match self.caller_claims(&request).await {
            Ok(verified) => verified,
            Err(refused) => {
                return match self.committed_token_step_up(&request).await? {
                    Some((_, committed)) => respond(committed),
                    None => Err(refused),
                };
            }
        };
        let client_ip = self.client_ip(&request)?;
        let completed = self
            .second_factors
            .step_up_complete(
                &sign_ins,
                sid::second_factor::StepUpCaller::Token(&verified),
                request.into_inner(),
                client_ip,
            )
            .await
            .map_err(second_factor_refusal)?;
        respond(completed)
    }

    // ── MFA credential management ──

    async fn delete_mfa_credential(
        &self,
        request: Request<DeleteMfaCredentialRequest>,
    ) -> Result<Response<DeleteMfaCredentialResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let verified = self.caller_claims(&request).await?;
        let (context, refused) = deferred_context(&request);
        deferred_second_factor(
            self.second_factors
                .delete(&sign_ins, &verified, context, request.into_inner())
                .await,
            refused,
        )
    }

    // ── Account deletion ──

    async fn confirm_account_deletion(
        &self,
        _request: Request<ConfirmAccountDeletionRequest>,
    ) -> Result<Response<ConfirmAccountDeletionResponse>, Status> {
        Err(not_in_this_build("account_deletion_confirmation"))
    }

    // ── Password Reset Flow (credential replacement) ──

    // Password reset = magic link → new OPAQUE → done.

    #[tracing::instrument(skip_all, fields(rpc = "request_password_reset"))]
    async fn request_password_reset(
        &self,
        request: Request<RequestPasswordResetRequest>,
    ) -> Result<Response<RequestPasswordResetResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        let message = request.get_ref();
        let selected = self
            .selected_application(
                request.extensions().get(),
                &message.client_id,
                &message.continuation,
            )
            .await?;
        self.password_resets(&sign_ins)
            .request(
                &message.principal,
                selected.as_ref().map(SelectedApplication::selection),
            )
            .await
            .map(Response::new)
            .map_err(password_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "verify_password_reset"))]
    async fn verify_password_reset(
        &self,
        request: Request<VerifyPasswordResetRequest>,
    ) -> Result<Response<VerifyPasswordResetResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Before the link's token is consumed: a reset that cannot prepare
        // its password leaves the link usable.
        let zkpp = self.require_zkpp()?;
        self.password_resets(&sign_ins)
            .verify(&zkpp, request.into_inner())
            .await
            .map(Response::new)
            .map_err(password_refusal)
    }

    /// The OPAQUE start of the replacement password, under the reset
    /// operation's own OPRF key, while its reset session is still verified.
    #[tracing::instrument(skip_all, fields(rpc = "execute_password_reset"))]
    async fn execute_password_reset(
        &self,
        request: Request<ExecutePasswordResetRequest>,
    ) -> Result<Response<ExecutePasswordResetResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        let zkpp = self.require_zkpp()?;
        self.password_resets(&sign_ins)
            .execute(&zkpp, request.into_inner())
            .await
            .map(Response::new)
            .map_err(password_refusal)
    }

    #[tracing::instrument(skip_all, fields(rpc = "complete_password_reset"))]
    async fn complete_password_reset(
        &self,
        request: Request<CompletePasswordResetRequest>,
    ) -> Result<Response<CompletePasswordResetResponse>, Status> {
        let sign_ins = self.sign_ins_of(&request);
        // Refused before the reset is consumed.
        let client = self
            .page_client(request.metadata(), request.extensions().get())
            .await?;
        self.admit_local_branch(request.metadata(), request.extensions().get())
            .await?;
        // A page on another site may replace the password, but its browser
        // would drop the session cookie: the reset signs nobody in there.
        let drops_session = self.page_drops_session(request.metadata()).await?;
        let client = (!drops_session).then_some(client);
        let client_ip = self.client_ip(&request)?;
        let user_agent = extract_user_agent(request.metadata());
        let zkpp = self.require_zkpp()?;
        // No session: the password is replaced and the client signs in with
        // it (the absent session fields say so).
        let sid::password::ResetCompleted {
            signed_in,
            return_url,
        } = self
            .password_resets(&sign_ins)
            .complete(
                zkpp,
                client,
                client_ip,
                user_agent.as_deref(),
                request.into_inner(),
            )
            .await
            .map_err(password_refusal)?;
        let return_url = return_url.map(String::from);
        let Some(signed_in) = signed_in else {
            return Ok(Response::new(CompletePasswordResetResponse {
                return_url,
                ..Default::default()
            }));
        };
        let expires_in = i32::try_from(signed_in.expires_in)
            .map_err(|e| internal("session lifetime beyond the response field", e))?;
        signed_in.respond(|session_id, _| CompletePasswordResetResponse {
            session_id: Some(session_id.into()),
            expires_in: Some(expires_in),
            return_url,
        })
    }
}

/// The token endpoint's RPC, as a native gRPC client calls it.
const OAUTH2_TOKEN_RPC: &str = "/sid.v1.authn.AuthService/OAuth2Token";

impl AuthServiceImpl {
    /// The token endpoint for `request`, received as `proof_target`: the
    /// request its DPoP proof must name, as the entry that received it saw
    /// it (RFC 9449 §4.3), never the name of this shared handler.
    pub(crate) async fn token_received_as(
        &self,
        request: Request<OAuth2TokenRequest>,
        proof_target: sid_authn::resource::RequestTarget,
    ) -> Result<Response<OAuth2TokenResponse>, Status> {
        let client_ip = self.client_ip(&request)?;
        let (metadata, _, req) = request.into_parts();
        // RFC 9449 §4.1, §4.3: the proof travels in exactly one `DPoP` HTTP
        // header (gRPC metadata `dpop`); the message has no field for it.
        let mut proofs = metadata.get_all("dpop").iter();
        let proof = match (proofs.next(), proofs.next()) {
            (None, _) => None,
            (Some(value), None) => Some(
                value
                    .to_str()
                    .map_err(|_| dpop_refusal("header is not ASCII"))?,
            ),
            (Some(_), Some(_)) => return Err(dpop_refusal("more than one DPoP header")),
        };
        self.oauth
            .token(
                &req,
                authorization(&metadata),
                client_ip,
                proof,
                &proof_target,
            )
            .await
            .map(Response::new)
            .map_err(oauth_refusal)
    }
}

/// The request's `Authorization` value (HTTP Basic client authentication);
/// a value that is not ASCII is no credential.
fn authorization(metadata: &tonic::metadata::MetadataMap) -> Option<&str> {
    metadata
        .get("authorization")
        .and_then(|value| value.to_str().ok())
}

/// The status an OAuth endpoint refusal answers with: each carries its
/// RFC 6749 (RFC 8628, RFC 9449) error for the HTTP form of the endpoint.
pub(crate) fn oauth_refusal(e: sid::oauth::OAuthError) -> Status {
    use sid::oauth::OAuthError as E;
    match e {
        E::Token { error, message } => token_refusal(error, message),
        // The interval grows by five seconds, which RetryInfo tells the
        // device. It is set only from DEVICE_CODE_POLL_INTERVAL_SECS, which
        // is positive.
        E::SlowDown { interval } => {
            let wait =
                u64::try_from(interval).expect("a device poll interval is never negative") + 5;
            token_error(TokenError::SlowDown, "poll less often")
                .with_retry_after(std::time::Duration::from_secs(wait))
                .into()
        }
        E::ClientRefused => client_refused(),
        E::Target(refusal) => target_refused(refusal),
        E::MissingParameter(field) => missing_parameter(field),
        E::Dpop(detail) => dpop_refusal(detail),
        E::Unavailable { what, cause } => dependency_unavailable(what, cause),
        E::Caller(e) => e.into_status(),
        E::RateLimited { rpm } => {
            ApiError::new(ErrorReason::RateLimitExceeded, "rate limit exceeded")
                .with_quota_violation(
                    "machine_user_token_requests",
                    format!("{rpm} token requests per minute"),
                )
                .with_retry_after(std::time::Duration::from_secs(60))
                .into()
        }
        E::PolicyChanged => authorize::policy_changed(),
        E::Store(e) => storage_failure(e),
        E::Internal => ApiError::internal().into(),
    }
}

/// The status for a refused authorization request. An unregistered redirect
/// URI is marked with `field = redirect_uri` (the front channel must not
/// redirect there); every other refusal carries the RFC 6749 §4.1.2.1 `error`
/// code in `oauthError`, to be sent to the verified redirect URI.
fn authorize_refusal(error: sid_authn::oauth2::AuthorizeError) -> Status {
    let refusal = ApiError::new(ErrorReason::InvalidFieldValue, error.to_string());
    match error {
        sid_authn::oauth2::AuthorizeError::UnregisteredRedirectUri => refusal
            .with_metadata("field", "redirect_uri")
            .with_field_violation("redirect_uri", error.to_string()),
        _ => refusal.with_metadata("oauthError", error.oauth_error()),
    }
    .into()
}

#[cfg(test)]
mod tests;
