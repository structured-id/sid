// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed sign-in rules a verified credential passes before a session is
//! created, for any authenticated account type: anomaly detection over the
//! account's sign-in history and the client address, then the login
//! requirements the host's policy states. The host supplies the history
//! store, where security events go and the address reputation record.

use std::fmt::Display;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use sid_core::models::session::AuthLevel;
use sid_core::models::session::SessionAuthentication;
use sid_plugin::SignInHistoryStore;
use tracing::{info, warn};

use crate::anomaly::{AnomalyDetector, Answered, LoginContext, RuleReaction};
use crate::captcha::{CaptchaChallenge, CaptchaGate, CaptchaProvider, CaptchaSubject};
use crate::geoip::GeoIpChain;
use crate::ip_intelligence::IpIntelligenceAggregator;
use crate::login_policy::{LoginDecision, LoginRequirements, Unmet};

mod admitted;
pub use admitted::{AdmittedKind, AdmittedSession};

/// How far back a sign-in from the same address or device counts as seen.
const SEEN_WINDOW: Duration = Duration::from_secs(90 * 24 * 3600);

/// Sign-ins from one country after which it is designated: impossible travel
/// between designated locations is not an anomaly.
const DESIGNATED_THRESHOLD: u32 = 3;

/// The auth level a successful sign-in with `auth_method` grants, checked
/// against the policy before a session exists.
///
/// When `passkey_satisfies_mfa` is true (CE default, NIST SP 800-63B §5.1.8),
/// a passkey with user verification satisfies MFA: possession and a
/// biometric or PIN are two factors. Without user verification a passkey is
/// one factor, so the level stays Basic.
pub fn implied_auth_level(
    auth_method: &str,
    passkey_satisfies_mfa: bool,
    user_verified: bool,
) -> AuthLevel {
    match auth_method {
        "webauthn" if passkey_satisfies_mfa && user_verified => AuthLevel::Standard,
        _ => AuthLevel::Basic,
    }
}

/// How a sign-in's credential was verified, as the rules weigh it.
#[derive(Debug, Clone, Copy)]
pub enum AttemptAuthentication<'a> {
    /// By this authority: the method's name (`opaque`, `webauthn`, ...) and
    /// the level and `amr` methods (RFC 8176) the session it creates records.
    Local {
        method: &'a str,
        assurance: AuthLevel,
        amr: &'a [String],
    },
    /// By an explicitly trusted issuer, as the authentication its accepted
    /// evidence attests: the policy weighs that level, step-up and methods,
    /// never a local method it was not.
    Accepted(&'a SessionAuthentication),
    /// By a configured upstream identity provider, which verified the user:
    /// this authority verified no method itself, and the session records
    /// that another provider signed the user in.
    Upstream {
        assurance: AuthLevel,
        amr: &'a [String],
    },
    /// By proof of the account's mailbox (`method` names the ceremony): weak
    /// possession over a second channel (`mca`, RFC 8176 §2), which admits
    /// only the limited mailbox continuation, never a full session.
    Mailbox { method: &'a str },
}

/// The methods a mailbox proof records: multiple-channel authentication.
const MAILBOX_AMR: &str = "mca";

impl AttemptAuthentication<'_> {
    /// The name the rules' log and security events give the method.
    fn method(&self) -> &str {
        match self {
            Self::Local { method, .. } | Self::Mailbox { method } => method,
            Self::Upstream { .. } => "upstream",
            Self::Accepted(_) => "federated",
        }
    }

    /// What a session this authentication admits may become.
    fn admits(&self) -> AdmittedKind {
        match self {
            Self::Mailbox { .. } => AdmittedKind::Mailbox,
            Self::Local { .. } | Self::Upstream { .. } | Self::Accepted(_) => AdmittedKind::Full,
        }
    }

    /// Whether this is already the stronger sign-in an anomaly rule asks for:
    /// an authentication established at the multi-factor level, by this
    /// authority or a trusted issuer. The level decides, never a method's name.
    fn answers_step_up(&self) -> bool {
        let level = match self {
            Self::Local { assurance, .. } | Self::Upstream { assurance, .. } => *assurance,
            Self::Accepted(evidence) => evidence.assurance_level,
            Self::Mailbox { .. } => AuthLevel::Basic,
        };
        answers_anomaly_step_up(level)
    }
}

/// Whether an authentication established at `level` is the stronger sign-in
/// an anomaly rule's step-up asks for: the multi-factor level, whatever
/// methods reached it. One criterion for the rules and for a pending sign-in
/// that still owes that step-up.
pub fn answers_anomaly_step_up(level: AuthLevel) -> bool {
    level >= AuthLevel::Standard
}

/// One verified sign-in as the rules see it.
pub struct SignInAttempt<'a> {
    pub client_ip: Option<IpAddr>,
    /// How the credential was verified.
    pub authentication: AttemptAuthentication<'a>,
    /// Pass earned by solving the CAPTCHA this sign-in was asked for.
    pub captcha_pass: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

/// Why the rules refused a sign-in.
#[derive(Debug)]
pub enum SignInRefusal {
    /// Refused outright: an absolute anomaly rule or the policy.
    Refused,
    /// Too many attempts: retry after the lockout.
    TooManyAttempts(Duration),
    /// The client must solve this challenge, then retry.
    CaptchaRequired(CaptchaChallenge),
    /// An anomaly rule asks for a stronger sign-in.
    StepUpAfterAnomaly(&'static str),
    /// The login requirements are unmet: each unmet one is named.
    StepUp(Unmet),
    /// The state the rules read could not be read: refused rather than
    /// passing with a rule switched off.
    Unavailable(String),
}

/// What a sign-in host supplies to the rules.
#[async_trait]
pub trait SignInSecurityHost: Send + Sync {
    /// The account the history belongs to.
    type Owner: Clone + Display + Send + Sync + 'static;
    type Error: Send + From<SignInRefusal>;

    fn history(&self) -> &dyn SignInHistoryStore<Owner = Self::Owner>;
    fn anomaly(&self) -> &AnomalyDetector;
    fn ip_intelligence(&self) -> &IpIntelligenceAggregator;
    fn geoip(&self) -> &GeoIpChain;
    fn captcha_gate(&self) -> &CaptchaGate;
    fn captcha_provider(&self) -> &dyn CaptchaProvider;

    /// Record a rule's reaction for `account` (best effort).
    async fn security_event(
        &self,
        account: &str,
        rule: &str,
        reaction: &str,
        reason: &str,
        client_ip: Option<IpAddr>,
    );

    /// Record a successful sign-in from `ip` for its reputation.
    async fn record_ip_reputation(&self, ip: &str) -> sid_core::Result<()>;

    /// Record a failed proof against `account` from `client_ip` in the
    /// host's own records (its activity list, its address reputation),
    /// beside the sign-in budget the rules count. A record the host must
    /// keep and cannot write refuses the attempt.
    async fn record_failed_sign_in(
        &self,
        account: &Self::Owner,
        client_ip: Option<IpAddr>,
    ) -> Result<(), Self::Error>;
}

/// The device a User-Agent names: the first 16 bytes of its SHA-256, shaped
/// as a version-4 UUID. The same User-Agent always names the same device.
pub fn device_id(user_agent: &str) -> uuid::Uuid {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(user_agent.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes)
}

fn unavailable<E: From<SignInRefusal>>(e: impl Display) -> E {
    SignInRefusal::Unavailable(e.to_string()).into()
}

/// What admitted a sign-in, for deciding it again: whether a CAPTCHA the
/// rules asked was answered by its pass, which is spent by then.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Admission {
    pub captcha_answered: bool,
}

/// What the rules weigh a sign-in against besides its own request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prior {
    /// Nothing: a sign-in judged for the first time.
    Fresh,
    /// A repeat of a sign-in already admitted and recorded from this address.
    Repeat(Option<IpAddr>),
    /// The same sign-in decided again after its commit was fenced, under
    /// the admission its first judgement made.
    Redecided(Admission),
}

/// Run the rules for `owner`'s verified sign-in under `requirements`, the
/// login requirements the host's policy states for it; what admitted it.
/// Nothing is recorded: a sign-in becomes evidence for later ones only once
/// its full session commits ([`record_signed_in`]).
pub async fn evaluate<H: SignInSecurityHost>(
    host: &H,
    owner: &H::Owner,
    attempt: SignInAttempt<'_>,
    requirements: &LoginRequirements,
) -> Result<(Admission, AdmittedSession<H::Owner>), H::Error> {
    let admits = admitted(owner, &attempt, requirements);
    let (admission, judged) = judge(host, owner, attempt, requirements, Prior::Fresh).await;
    judged.map(|()| (admission, admits))
}

/// What the rules decide about a verified sign-in that may owe a step-up.
#[derive(Debug)]
pub enum Evaluated<O> {
    /// Admitted: this session commits.
    Admitted(Admission, AdmittedSession<O>),
    /// The requirements or an anomaly rule owe a step-up (`owed`): the
    /// sign-in may wait for it as `pending`, its pending context, when one of
    /// the account's factors answers it.
    Owed {
        owed: SignInRefusal,
        pending: AdmittedSession<O>,
    },
}

/// [`evaluate`], deciding the pending context of a sign-in that owes a
/// step-up instead of refusing it: whether a factor completes that context
/// is the caller's to establish. A mailbox proof owes nothing a factor
/// completes: its step-up stays a refusal.
pub async fn evaluate_or_await<H>(
    host: &H,
    owner: &H::Owner,
    attempt: SignInAttempt<'_>,
    requirements: &LoginRequirements,
) -> Result<Evaluated<H::Owner>, SignInRefusal>
where
    H: SignInSecurityHost<Error = SignInRefusal>,
{
    let admits = admitted(owner, &attempt, requirements);
    let (admission, judged) = judge(host, owner, attempt, requirements, Prior::Fresh).await;
    match judged {
        Ok(()) => Ok(Evaluated::Admitted(admission, admits)),
        Err(owed @ (SignInRefusal::StepUp(_) | SignInRefusal::StepUpAfterAnomaly(_)))
            if admits.kind() != AdmittedKind::Mailbox =>
        {
            let pending =
                admits.awaiting_second_factor(matches!(owed, SignInRefusal::StepUpAfterAnomaly(_)));
            Ok(Evaluated::Owed { owed, pending })
        }
        Err(refused) => Err(refused),
    }
}

/// The session `attempt` admits for `owner` under `requirements` once the
/// rules pass it: what its authentication may become, as it established it.
fn admitted<O: Clone>(
    owner: &O,
    attempt: &SignInAttempt<'_>,
    requirements: &LoginRequirements,
) -> AdmittedSession<O> {
    let mut decided = probe(
        owner.clone(),
        attempt.authentication,
        jiff::Timestamp::now(),
    );
    decided.ip_address = attempt.client_ip;
    AdmittedSession::decided(
        &decided,
        attempt.authentication.admits(),
        requirements.fence,
    )
}

/// Run the rules again for `owner`'s sign-in that `admitted` admitted, whose
/// commit was fenced by a policy written meanwhile, under `requirements`, the
/// policy in force now: a CAPTCHA counts as answered only when its first
/// judgement answered one, and one it did not ask is answered only by a pass
/// the attempt still has.
pub async fn redecide<H: SignInSecurityHost>(
    host: &H,
    owner: &H::Owner,
    attempt: SignInAttempt<'_>,
    requirements: &LoginRequirements,
    admission: Admission,
) -> Result<(Admission, AdmittedSession<H::Owner>), H::Error> {
    let admits = admitted(owner, &attempt, requirements);
    let (admission, judged) = judge(
        host,
        owner,
        attempt,
        requirements,
        Prior::Redecided(admission),
    )
    .await;
    judged.map(|()| (admission, admits))
}

/// Run the same rules as [`evaluate`] without recording anything: for a
/// repeat of `owner`'s sign-in already admitted and recorded from
/// `admitted_from`, which must still meet the rules of its own request but
/// is no further sign-in. That admission answers a CAPTCHA requirement for
/// a repeat from the same address, as a pass answers it for the sign-in it
/// was solved for; every other rule applies as it stands now.
pub async fn check<H: SignInSecurityHost>(
    host: &H,
    owner: &H::Owner,
    attempt: SignInAttempt<'_>,
    requirements: &LoginRequirements,
    admitted_from: Option<IpAddr>,
) -> Result<(), H::Error> {
    judge(
        host,
        owner,
        attempt,
        requirements,
        Prior::Repeat(admitted_from),
    )
    .await
    .1
}

/// The session `owner`'s sign-in authenticated by `authentication` would
/// create, as the requirements see it at `now` before it exists.
fn probe<O>(
    owner: O,
    authentication: AttemptAuthentication<'_>,
    now: jiff::Timestamp,
) -> sid_core::models::Session<O> {
    match authentication {
        AttemptAuthentication::Local { assurance, amr, .. } => {
            crate::login_policy::local_authentication(owner, assurance, amr, now)
        }
        AttemptAuthentication::Upstream { assurance, amr } => {
            let mut probe = crate::login_policy::local_authentication(owner, assurance, amr, now);
            probe.external_sign_in = Some(sid_core::models::ExternalSignIn::Upstream);
            probe
        }
        AttemptAuthentication::Mailbox { .. } => crate::login_policy::local_authentication(
            owner,
            AuthLevel::Basic,
            &[MAILBOX_AMR.to_string()],
            now,
        ),
        // An accepted authentication keeps the time and elevation its issuer
        // stated.
        AttemptAuthentication::Accepted(accepted) => {
            let mut probe = crate::login_policy::local_authentication(
                owner,
                accepted.assurance_level,
                &accepted.amr,
                now,
            );
            probe.elevation = accepted.elevation;
            probe.authenticated_at = accepted.authenticated_at;
            // As the admitted session records it.
            probe.external_sign_in = Some(sid_core::models::ExternalSignIn::Federated);
            probe
        }
    }
}

/// How a first factor's sign-in is judged.
#[cfg(feature = "keyed")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Judged {
    /// Its first judgement.
    Fresh,
    /// Decided again after its commit was fenced, under what its first
    /// judgement admitted: judged by the rules of its own request, a CAPTCHA
    /// it already passed counting as passed.
    Again(Admission),
}

/// What the rules decide about a first-factor sign-in.
#[cfg(feature = "keyed")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstFactor<O> {
    /// Admitted: this full session commits.
    Admitted(AdmittedSession<O>),
    /// A second factor is owed, one of `factors` the account has enrolled or,
    /// with none ever enrolled, one of `enrollable` it enrolls first: the
    /// sign-in gets `pending`, its pending context. Its kind records whether
    /// an anomaly rule's step-up owes the factor, which the context keeps so
    /// no continuation (a passkey registration among them) completes it
    /// before a confirmation answers it.
    AwaitsSecondFactor {
        factors: Vec<sid_proto::sid::v1::StepUpMethod>,
        enrollable: Vec<sid_proto::sid::v1::StepUpMethod>,
        pending: AdmittedSession<O>,
    },
}

/// Why a first factor's sign-in was not decided.
#[cfg(feature = "keyed")]
#[derive(Debug)]
pub enum FirstFactorRefusal {
    /// The rules refused it, or owe a step-up no factor of the account answers.
    Rules(SignInRefusal),
    /// The account's second factors could not be read.
    Factors(crate::second_factor::FactorError),
}

#[cfg(feature = "keyed")]
impl From<SignInRefusal> for FirstFactorRefusal {
    fn from(refusal: SignInRefusal) -> Self {
        Self::Rules(refusal)
    }
}

/// Decide `owner`'s sign-in whose first factor `attempt` verified, under
/// `requirements` (with the account's protection): the rules of
/// [`evaluate`] (or [`redecide`] when `judged` is [`Judged::Again`]), then,
/// when they owe the requirements or an anomaly rule's step-up, the second
/// factor from `credentials` that answers it; with what the rules admitted,
/// a CAPTCHA this attempt passed included, also for a sign-in that owes its
/// second factor. Every authority's password and passkey sign-in is decided
/// here.
#[cfg(feature = "keyed")]
pub async fn first_factor<H>(
    host: &H,
    credentials: &dyn sid_plugin::CredentialStore<Owner = H::Owner>,
    owner: &H::Owner,
    attempt: SignInAttempt<'_>,
    requirements: &LoginRequirements,
    passkey_satisfies_mfa: bool,
    judged: Judged,
) -> Result<(FirstFactor<H::Owner>, Admission), FirstFactorRefusal>
where
    H: SignInSecurityHost<Error = SignInRefusal>,
    H::Owner: Copy,
{
    let authentication = attempt.authentication;
    let client_ip = attempt.client_ip;
    let admits = admitted(owner, &attempt, requirements);
    let prior = match judged {
        Judged::Fresh => Prior::Fresh,
        Judged::Again(admitted) => Prior::Redecided(admitted),
    };
    // What the rules admitted stays with the attempt even when they owe a
    // step-up: a CAPTCHA pass it spent is not asked again if the sign-in is
    // decided again after a policy change.
    let (admission, judgement) = judge(host, owner, attempt, requirements, prior).await;
    let owed = match judgement {
        Ok(()) => return Ok((FirstFactor::Admitted(admits), admission)),
        Err(owed @ (SignInRefusal::StepUp(_) | SignInRefusal::StepUpAfterAnomaly(_))) => owed,
        Err(refused) => return Err(refused.into()),
    };
    // A mailbox proof never completes into a full session: what it owes is
    // refused, with no pending context a factor could complete.
    if admits.kind() == AdmittedKind::Mailbox {
        return Err(owed.into());
    }
    let now = jiff::Timestamp::now();
    let mut first = probe(*owner, authentication, now);
    first.ip_address = client_ip;
    // An anomaly asks a second factor whatever the requirements: that factor
    // comes first, and an owed passkey registration after it.
    let factor_first;
    let requirements = if matches!(owed, SignInRefusal::StepUpAfterAnomaly(_))
        && requirements.passkey_enrollment
    {
        let mut without = requirements.clone();
        without.passkey_enrollment = false;
        factor_first = without;
        &factor_first
    } else {
        requirements
    };
    let factors =
        crate::second_factor::offered_factors(credentials, *owner, requirements, &first, now)
            .await
            .map_err(FirstFactorRefusal::Factors)?;
    let enrollable = if factors.is_empty() {
        crate::second_factor::enrollable_factors(
            credentials,
            *owner,
            requirements,
            &first,
            passkey_satisfies_mfa,
            now,
        )
        .await
        .map_err(FirstFactorRefusal::Factors)?
    } else {
        Vec::new()
    };
    if factors.is_empty() && enrollable.is_empty() {
        return Err(owed.into());
    }
    let pending = AdmittedSession::decided(
        &first,
        AdmittedKind::AwaitingSecondFactor {
            requires_anomaly_step_up: matches!(owed, SignInRefusal::StepUpAfterAnomaly(_)),
        },
        requirements.fence,
    );
    Ok((
        FirstFactor::AwaitsSecondFactor {
            factors,
            enrollable,
            pending,
        },
        admission,
    ))
}

/// What a host's commit of a decided first-factor sign-in came to.
#[cfg(feature = "keyed")]
#[derive(Debug)]
pub enum Committed<T> {
    /// The session, or the pending context, committed.
    Done(T),
    /// The commit was fenced: the proof or the policy it was decided under
    /// changed meanwhile.
    Fenced,
}

/// Decide and commit a first-factor sign-in under `requirements`, the policy
/// in force when it started: `decide_commit` runs [`first_factor`] for the
/// requirements and judgement it is given and the host's commit of its
/// outcome. A commit fenced by a policy written meanwhile is decided once
/// more under the policy `current` reads now, judged again
/// ([`Judged::Again`]) so nothing is counted twice and a CAPTCHA already
/// passed stays passed; it then commits or is refused by that policy. When
/// the policy did not change, the proof did: the sign-in is refused with
/// `fenced()`, as is a second fence.
#[cfg(feature = "keyed")]
pub async fn decide_and_commit<T, E, D, DF, C, CF>(
    requirements: LoginRequirements,
    mut decide_commit: D,
    current: C,
    fenced: impl Fn() -> E,
) -> Result<T, E>
where
    D: FnMut(LoginRequirements, Judged) -> DF,
    DF: core::future::Future<Output = Result<(Committed<T>, Admission), E>>,
    C: FnOnce() -> CF,
    CF: core::future::Future<Output = Result<LoginRequirements, E>>,
{
    let decided = requirements.fence;
    let admitted = match decide_commit(requirements, Judged::Fresh).await? {
        (Committed::Done(done), _) => return Ok(done),
        (Committed::Fenced, admitted) => admitted,
    };
    let current = current().await?;
    if current.fence == decided {
        return Err(fenced());
    }
    match decide_commit(current, Judged::Again(admitted)).await? {
        (Committed::Done(done), _) => Ok(done),
        (Committed::Fenced, _) => Err(fenced()),
    }
}

/// The rules themselves, weighed against `prior`: what this attempt passed
/// (a CAPTCHA its pass answered), whatever they decided, and their decision.
async fn judge<H: SignInSecurityHost>(
    host: &H,
    owner: &H::Owner,
    attempt: SignInAttempt<'_>,
    requirements: &LoginRequirements,
    prior: Prior,
) -> (Admission, Result<(), H::Error>) {
    let mut passed = Admission::default();
    let decision = judge_into(host, owner, attempt, requirements, prior, &mut passed).await;
    (passed, decision)
}

/// [`judge`], noting in `passed` what the attempt passed as it goes.
async fn judge_into<H: SignInSecurityHost>(
    host: &H,
    owner: &H::Owner,
    attempt: SignInAttempt<'_>,
    requirements: &LoginRequirements,
    prior: Prior,
    passed: &mut Admission,
) -> Result<(), H::Error> {
    let identity = owner.to_string();
    let client_ip = attempt.client_ip;

    let geo_location = match client_ip {
        Some(ip) => host.geoip().resolve(ip).await,
        None => None,
    };
    let country = geo_location.as_ref().map(|g| g.country.clone());

    // A provider that cannot answer refuses the sign-in: an unknown address
    // would pass the blocklist it could not check.
    let ip_classification = match client_ip {
        Some(ip) => host
            .ip_intelligence()
            .classify(ip)
            .await
            .map_err(unavailable)?,
        None => Default::default(),
    };

    // An unreadable history refuses like unreadable attempt state: an empty
    // one would switch the travel and location checks off.
    let history = host.history();
    let previous = history
        .get_most_recent_session_ip(owner.clone())
        .await
        .map_err(unavailable)?;
    let prev_login_at = previous.as_ref().map(|(_, at)| *at);

    let new_ip = match client_ip {
        Some(ip) => !history
            .has_recent_session_from_ip(owner.clone(), ip, SEEN_WINDOW)
            .await
            .map_err(unavailable)?,
        None => false,
    };

    // The previous session's location, resolved only with a current one to
    // compare against.
    let (prev_latitude, prev_longitude, prev_country) = match (&geo_location, &previous) {
        (Some(_), Some((prev_ip, _))) => match host.geoip().resolve(*prev_ip).await {
            Some(prev) => (
                Some(prev.latitude),
                Some(prev.longitude),
                Some(prev.country),
            ),
            None => (None, None, None),
        },
        _ => (None, None, None),
    };

    let designated_countries = history
        .get_designated_countries(owner.clone())
        .await
        .map_err(unavailable)?;

    let new_device = match attempt.user_agent {
        Some(ua) => !history
            .has_recent_session_from_device(owner.clone(), device_id(ua), SEEN_WINDOW)
            .await
            .map_err(unavailable)?,
        None => false,
    };

    let ctx = LoginContext {
        identity: identity.clone(),
        ip: client_ip,
        country,
        failed: false, // evaluated after the credential was verified
        new_device,
        new_ip,
        is_tor_exit: ip_classification.is_tor_exit(),
        is_datacenter_ip: ip_classification.is_datacenter(),
        is_blocklisted: ip_classification.is_blocklisted(),
        latitude: geo_location.as_ref().map(|g| g.latitude),
        longitude: geo_location.as_ref().map(|g| g.longitude),
        prev_latitude,
        prev_longitude,
        prev_login_at,
        prev_country,
        designated_countries,
    };

    // Every rule runs on every sign-in; a solved CAPTCHA answers only a
    // CAPTCHA requirement, never a lockout or a block. Rules that cannot read
    // the shared attempt state refuse rather than skip the lockout.
    let mut answered = Answered {
        step_up: attempt.authentication.answers_step_up(),
        captcha: false,
    };
    let mut rule_match = host
        .anomaly()
        .evaluate_answered(&ctx, answered, requirements.new_device)
        .await
        .map_err(unavailable)?;
    let subject = CaptchaSubject {
        account: identity.clone(),
        client_ip,
    };
    // The first step-up this sign-in owes. A second factor may yet answer it
    // and nothing judges the rules again then, so the rules after it have
    // their say now: a stricter one answers first.
    let mut owed_step_up = None;
    loop {
        match rule_match.reaction {
            RuleReaction::StepUp => {
                warn!(account = %identity, rule = rule_match.rule, reason = %rule_match.reason, "Anomaly: StepUp required");
                host.security_event(
                    &identity,
                    rule_match.rule,
                    rule_match.reaction.as_str(),
                    &rule_match.reason,
                    client_ip,
                )
                .await;
                owed_step_up.get_or_insert(rule_match.rule);
                answered.step_up = true;
            }
            RuleReaction::RequireCaptcha => {
                // The admission being repeated was itself judged from that
                // address: no pass is spent on its repeat. A sign-in decided
                // again counts only the CAPTCHA its first judgement answered;
                // a pass it did not spend then still answers one asked now.
                answered.captcha = match (prior, attempt.captcha_pass) {
                    (Prior::Repeat(from), _) if from == client_ip => true,
                    (
                        Prior::Redecided(Admission {
                            captcha_answered: true,
                        }),
                        _,
                    ) => true,
                    (_, Some(pass)) => host
                        .captcha_gate()
                        .redeem(pass, &subject)
                        .await
                        .map_err(unavailable)?,
                    (_, None) => false,
                };
                if !answered.captcha {
                    break;
                }
                passed.captcha_answered = true;
                // The rules after the CAPTCHA's still have their say.
                info!(account = %identity, rule = rule_match.rule, "Anomaly: RequireCaptcha answered by a solved challenge");
            }
            _ => break,
        }
        rule_match = host
            .anomaly()
            .evaluate_answered(&ctx, answered, requirements.new_device)
            .await
            .map_err(unavailable)?;
    }
    let event = |reaction: &'static str| {
        host.security_event(
            &identity,
            rule_match.rule,
            reaction,
            &rule_match.reason,
            client_ip,
        )
    };
    match rule_match.reaction {
        // What passed here is the step-up still owed, not an allowed sign-in.
        RuleReaction::Allow if owed_step_up.is_some() => {}
        RuleReaction::Allow => {
            if rule_match.rule == "location_switch" {
                info!(
                    account = %identity,
                    rule = "location_switch",
                    reason = %rule_match.reason,
                    "Impossible travel suppressed: both locations are designated"
                );
                event("allow").await;
            } else if rule_match.rule != "none" {
                info!(account = %identity, rule = rule_match.rule, "Anomaly: the rule passed the sign-in");
                event("allow").await;
            }
        }
        RuleReaction::HardNo => {
            warn!(account = %identity, rule = rule_match.rule, reason = %rule_match.reason, "Anomaly: HardNo, sign-in denied");
            event(rule_match.reaction.as_str()).await;
            return Err(SignInRefusal::Refused.into());
        }
        RuleReaction::Block => {
            warn!(account = %identity, rule = rule_match.rule, reason = %rule_match.reason, "Anomaly: Block, sign-in denied");
            event(rule_match.reaction.as_str()).await;
            return Err(SignInRefusal::TooManyAttempts(host.anomaly().lockout_duration()).into());
        }
        RuleReaction::RequireCaptcha => {
            warn!(account = %identity, rule = rule_match.rule, reason = %rule_match.reason, "Anomaly: RequireCaptcha, issuing a CAPTCHA challenge");
            event(rule_match.reaction.as_str()).await;
            // The challenge is recorded for this sign-in, so solving it
            // earns a pass only for this account from this client.
            let challenge = host.captcha_provider().create_challenge();
            host.captcha_gate()
                .asked(&challenge.challenge_id, &subject)
                .await
                .map_err(unavailable)?;
            return Err(SignInRefusal::CaptchaRequired(challenge).into());
        }
        // Answered above: every step-up left the loop as owed.
        RuleReaction::StepUp => {}
    }
    if let Some(rule) = owed_step_up {
        return Err(SignInRefusal::StepUpAfterAnomaly(rule).into());
    }

    // The login requirements, checked on a probe of the session the sign-in
    // would create: the real one does not exist yet.
    let now = jiff::Timestamp::now();
    let probe = probe(owner.clone(), attempt.authentication, now);
    let method = attempt.authentication.method();
    match requirements.decide(&probe, now) {
        LoginDecision::Allow { audited } if !audited.is_empty() => {
            info!(account = %identity, method, unmet = ?audited, "Login requirements unmet, allowed by audit enforcement");
        }
        LoginDecision::Allow { .. } => {}
        LoginDecision::StepUp(unmet) => {
            info!(account = %identity, method, ?unmet, "Login requirements: step-up required");
            return Err(SignInRefusal::StepUp(unmet).into());
        }
    }
    Ok(())
}

/// Record `owner`'s sign-in from `client_ip` as evidence for later ones,
/// once its full session committed: admitted outright or completed by a
/// further factor. A refused, fenced or pending sign-in and a redelivery of
/// a committed one record nothing.
pub async fn record_signed_in<H: SignInSecurityHost>(
    host: &H,
    owner: &H::Owner,
    client_ip: Option<IpAddr>,
) {
    let geo_location = match client_ip {
        Some(ip) => host.geoip().resolve(ip).await,
        None => None,
    };
    record_evidence(host, owner, client_ip, geo_location.as_ref()).await;
}

/// Refuse while failed attempts against `account` hold a lockout.
pub async fn refuse_if_locked<H: SignInSecurityHost>(
    host: &H,
    account: &H::Owner,
) -> Result<(), H::Error> {
    if host
        .anomaly()
        .lockout_active(&account.to_string())
        .await
        .map_err(unavailable::<H::Error>)?
    {
        return Err(SignInRefusal::TooManyAttempts(host.anomaly().lockout_duration()).into());
    }
    Ok(())
}

/// Count a wrong proof against `account`'s sign-in budget and against
/// `client_ip`, and in the host's own records. An attempt that cannot be
/// counted refuses the request: an uncounted guess would never reach the
/// lockout.
pub async fn record_failed_sign_in<H: SignInSecurityHost>(
    host: &H,
    account: &H::Owner,
    client_ip: Option<IpAddr>,
) -> Result<(), H::Error> {
    host.anomaly()
        .record_failed_attempt(&account.to_string())
        .await
        .map_err(unavailable::<H::Error>)?;
    if let Some(ip) = client_ip {
        host.anomaly()
            .record_ip_attempt(ip)
            .await
            .map_err(unavailable::<H::Error>)?;
    }
    host.record_failed_sign_in(account, client_ip).await
}

/// `judging`, the verification of a further proof of `account` (a second
/// factor of a pending sign-in, a step-up of a live session), within the
/// account's sign-in budget: a locked-out account has nothing judged, and
/// a proof `is_wrong` names is counted against the account and `client_ip`.
/// One budget for every context a proof is given in, shared by every
/// replica. The outer error is the budget's refusal; the inner result is
/// the judgement's own.
pub async fn judged_within_budget<H, T, E>(
    host: &H,
    account: &H::Owner,
    client_ip: Option<IpAddr>,
    judging: impl std::future::Future<Output = Result<T, E>>,
    is_wrong: impl FnOnce(&E) -> bool,
) -> Result<Result<T, E>, H::Error>
where
    H: SignInSecurityHost,
{
    refuse_if_locked(host, account).await?;
    let judged = judging.await;
    if let Err(e) = &judged
        && is_wrong(e)
    {
        record_failed_sign_in(host, account, client_ip).await?;
    }
    Ok(judged)
}

/// Evidence for later sign-ins, not limits on this one: the address's
/// reputation and the login location. A failed write is reported and the
/// sign-in proceeds.
async fn record_evidence<H: SignInSecurityHost>(
    host: &H,
    owner: &H::Owner,
    client_ip: Option<IpAddr>,
    geo_location: Option<&sid_plugin::geoip::GeoLocation>,
) {
    if let Some(ip) = client_ip
        && let Err(e) = host.record_ip_reputation(&ip.to_string()).await
    {
        warn!(error = %e, "failed to record IP reputation event");
    }
    if let Some(geo) = geo_location
        && let Err(e) = host
            .history()
            .record_login_location(
                owner.clone(),
                &geo.country,
                geo.latitude,
                geo.longitude,
                DESIGNATED_THRESHOLD,
            )
            .await
    {
        warn!(error = %e, "failed to record login location");
    }
}

#[cfg(test)]
mod tests;
