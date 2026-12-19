// SPDX-License-Identifier: AGPL-3.0-only

use std::net::IpAddr;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use sid_core::models::ProfileId;
use sid_core::models::SecurityPolicy;
use sid_core::models::security_policy::{NetworkPolicy, NetworkViolationReaction};
use sid_plugin::CacheBackend;
use sid_plugin::cache::InMemoryCacheBackend;

use super::*;
use crate::captcha::SidPowProvider;
use crate::ip_intelligence::{IpClassification, IpIntelError, IpIntelligenceProvider, IpLabel};
use crate::login_policy::{FixedLoginPolicy, LoginPolicySource};

const CLIENT: &str = "203.0.113.7";

/// An account that signed in before, from another address and device: the
/// new-device rule asks every sign-in here for a stronger one.
struct KnownElsewhere;

#[async_trait]
impl SignInHistoryStore for KnownElsewhere {
    type Owner = ProfileId;

    async fn get_most_recent_session_ip(
        &self,
        _: ProfileId,
    ) -> sid_core::Result<Option<(IpAddr, Timestamp)>> {
        Ok(Some(("198.51.100.1".parse().unwrap(), Timestamp::now())))
    }

    async fn has_recent_session_from_ip(
        &self,
        _: ProfileId,
        _: IpAddr,
        _: Duration,
    ) -> sid_core::Result<bool> {
        Ok(false)
    }

    async fn has_recent_session_from_device(
        &self,
        _: ProfileId,
        _: uuid::Uuid,
        _: Duration,
    ) -> sid_core::Result<bool> {
        Ok(false)
    }

    async fn record_login_location(
        &self,
        _: ProfileId,
        _: &str,
        _: f64,
        _: f64,
        _: u32,
    ) -> sid_core::Result<()> {
        Ok(())
    }

    async fn get_designated_countries(&self, _: ProfileId) -> sid_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// Puts every address on a threat blocklist.
struct Blocklist;

#[async_trait]
impl IpIntelligenceProvider for Blocklist {
    async fn classify(&self, _: IpAddr) -> Result<Option<IpClassification>, IpIntelError> {
        Ok(Some(IpClassification {
            labels: vec![IpLabel::Blocklisted],
            risk_score: None,
            source: "test".to_owned(),
            expires_at: Timestamp::now() + SignedDuration::from_hours(1),
        }))
    }

    async fn refresh(&self) -> Result<(), IpIntelError> {
        Ok(())
    }

    fn source_name(&self) -> &str {
        "test"
    }
}

struct Host {
    history: KnownElsewhere,
    anomaly: AnomalyDetector,
    intelligence: IpIntelligenceAggregator,
    geoip: GeoIpChain,
    gate: CaptchaGate,
    captcha: SidPowProvider,
    /// The rule and reaction of each security event.
    events: std::sync::Mutex<Vec<(String, String)>>,
    /// The sign-ins recorded as evidence (their address's reputation).
    recorded: std::sync::atomic::AtomicUsize,
    /// The failed proofs recorded in the host's own records.
    failed: std::sync::atomic::AtomicUsize,
}

impl Host {
    fn new(providers: Vec<Arc<dyn IpIntelligenceProvider>>) -> (Self, Arc<dyn CacheBackend>) {
        let cache: Arc<dyn CacheBackend> = Arc::new(InMemoryCacheBackend::new());
        let host = Self {
            history: KnownElsewhere,
            anomaly: AnomalyDetector::ce_default(Arc::new(
                sid_plugin::InProcessCeremonyState::new(),
            )),
            intelligence: IpIntelligenceAggregator::new(
                providers,
                cache.clone(),
                Duration::from_secs(60),
            ),
            geoip: GeoIpChain::empty(cache.clone()),
            gate: CaptchaGate::new(
                Arc::new(sid_plugin::InProcessCeremonyState::new()),
                crate::test_support::key_manager(),
            ),
            captcha: SidPowProvider::new([0; 32], 1, 60),
            events: Default::default(),
            recorded: Default::default(),
            failed: Default::default(),
        };
        (host, cache)
    }
}

#[derive(Debug)]
struct Refused(SignInRefusal);

impl From<SignInRefusal> for Refused {
    fn from(refusal: SignInRefusal) -> Self {
        Self(refusal)
    }
}

#[async_trait]
impl SignInSecurityHost for Host {
    type Owner = ProfileId;
    type Error = Refused;

    fn history(&self) -> &dyn SignInHistoryStore<Owner = ProfileId> {
        &self.history
    }
    fn anomaly(&self) -> &AnomalyDetector {
        &self.anomaly
    }
    fn ip_intelligence(&self) -> &IpIntelligenceAggregator {
        &self.intelligence
    }
    fn geoip(&self) -> &GeoIpChain {
        &self.geoip
    }
    fn captcha_gate(&self) -> &CaptchaGate {
        &self.gate
    }
    fn captcha_provider(&self) -> &dyn CaptchaProvider {
        &self.captcha
    }
    async fn security_event(
        &self,
        _: &str,
        rule: &str,
        reaction: &str,
        _: &str,
        _: Option<IpAddr>,
    ) {
        self.events
            .lock()
            .unwrap()
            .push((rule.to_owned(), reaction.to_owned()));
    }
    async fn record_ip_reputation(&self, _: &str) -> sid_core::Result<()> {
        self.recorded
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    async fn record_failed_sign_in(&self, _: &ProfileId, _: Option<IpAddr>) -> Result<(), Refused> {
        self.failed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// [`Host`] as [`first_factor`] takes it: refusing with the rules' own
/// refusal.
struct Rules<'a>(&'a Host);

#[async_trait]
impl SignInSecurityHost for Rules<'_> {
    type Owner = ProfileId;
    type Error = SignInRefusal;

    fn history(&self) -> &dyn SignInHistoryStore<Owner = ProfileId> {
        self.0.history()
    }
    fn anomaly(&self) -> &AnomalyDetector {
        self.0.anomaly()
    }
    fn ip_intelligence(&self) -> &IpIntelligenceAggregator {
        self.0.ip_intelligence()
    }
    fn geoip(&self) -> &GeoIpChain {
        self.0.geoip()
    }
    fn captcha_gate(&self) -> &CaptchaGate {
        self.0.captcha_gate()
    }
    fn captcha_provider(&self) -> &dyn CaptchaProvider {
        self.0.captcha_provider()
    }
    async fn security_event(
        &self,
        account: &str,
        rule: &str,
        reaction: &str,
        reason: &str,
        ip: Option<IpAddr>,
    ) {
        self.0
            .security_event(account, rule, reaction, reason, ip)
            .await;
    }
    async fn record_ip_reputation(&self, ip: &str) -> sid_core::Result<()> {
        self.0.record_ip_reputation(ip).await
    }
    async fn record_failed_sign_in(
        &self,
        account: &ProfileId,
        ip: Option<IpAddr>,
    ) -> Result<(), SignInRefusal> {
        self.0
            .record_failed_sign_in(account, ip)
            .await
            .map_err(|Refused(refusal)| refusal)
    }
}

fn accepted(assurance_level: AuthLevel, amr: &[&str]) -> SessionAuthentication {
    SessionAuthentication {
        assurance_level,
        elevation: None,
        authenticated_at: Timestamp::now(),
        amr: amr.iter().map(|m| (*m).to_owned()).collect(),
    }
}

/// The rules' answer to `authentication` from a new device and address.
async fn judged(
    host: &Host,
    owner: ProfileId,
    authentication: AttemptAuthentication<'_>,
) -> Result<(), Refused> {
    let requirements = FixedLoginPolicy::of(&SecurityPolicy::ce_default())
        .requirements(None)
        .await
        .unwrap();
    evaluate(
        host,
        &owner,
        SignInAttempt {
            client_ip: CLIENT.parse().ok(),
            authentication,
            captcha_pass: None,
            user_agent: Some("a new browser"),
        },
        &requirements,
    )
    .await
    .map(|_| ())
}

/// A password sign-in from a new device and address decided again under a
/// policy that now asks such a sign-in for a CAPTCHA, after a first
/// judgement that admitted it with `admitted`.
async fn redecided(host: &Host, admitted: Admission) -> Result<Admission, Refused> {
    let mut requirements = FixedLoginPolicy::of(&SecurityPolicy::ce_default())
        .requirements(None)
        .await
        .unwrap();
    requirements.new_device = RuleReaction::RequireCaptcha;
    let amr = vec!["pwd".to_owned(), "otp".to_owned()];
    redecide(
        host,
        &ProfileId::generate(),
        SignInAttempt {
            client_ip: CLIENT.parse().ok(),
            authentication: AttemptAuthentication::Local {
                method: "opaque",
                assurance: AuthLevel::Standard,
                amr: &amr,
            },
            captcha_pass: None,
            user_agent: Some("a new browser"),
        },
        &requirements,
        admitted,
    )
    .await
    .map(|(admission, _)| admission)
}

/// Regression: a sign-in decided again after a policy write that now asks
/// a CAPTCHA was treated as a repeat from its own address, and committed
/// without the CAPTCHA it was never asked. It is asked one now.
#[tokio::test]
async fn a_redecided_sign_in_answers_a_newly_asked_captcha() {
    let (host, _) = Host::new(Vec::new());
    let refused = redecided(&host, Admission::default()).await;
    assert!(
        matches!(refused, Err(Refused(SignInRefusal::CaptchaRequired(_)))),
        "{refused:?}"
    );
}

/// A CAPTCHA its first judgement answered, with the pass that is spent by
/// then, still answers the same requirement when the sign-in is decided
/// again.
#[tokio::test]
async fn a_redecided_sign_in_keeps_the_captcha_it_answered() {
    let (host, _) = Host::new(Vec::new());
    let admission = redecided(
        &host,
        Admission {
            captcha_answered: true,
        },
    )
    .await
    .expect("the answered CAPTCHA still answers it");
    assert!(admission.captcha_answered);
}

/// A passkey with user verification signs in at the multi-factor level by
/// itself: what the rule asks for is already there, on any path.
#[tokio::test]
async fn a_verified_passkey_answers_the_rule() {
    let (host, _) = Host::new(Vec::new());
    let amr = vec!["hwk".to_owned(), "user".to_owned()];
    let local = AttemptAuthentication::Local {
        method: "webauthn",
        assurance: implied_auth_level("webauthn", true, true),
        amr: &amr,
    };
    judged(&host, ProfileId::generate(), local).await.unwrap();
}

/// An issuer's accepted second factor answers it the same way.
#[tokio::test]
async fn accepted_multi_factor_evidence_answers_the_rule() {
    let (host, _) = Host::new(Vec::new());
    for level in [
        AuthLevel::Standard,
        AuthLevel::Elevated,
        AuthLevel::Critical,
    ] {
        let evidence = accepted(level, &["pwd", "otp"]);
        judged(
            &host,
            ProfileId::generate(),
            AttemptAuthentication::Accepted(&evidence),
        )
        .await
        .unwrap();
    }
}

/// One factor answers nothing, whatever the method names say: the level is
/// what was established.
#[tokio::test]
async fn one_factor_does_not() {
    let (host, _) = Host::new(Vec::new());
    let evidence = accepted(AuthLevel::Basic, &["pwd", "mfa"]);
    let amr = vec!["pwd".to_owned()];
    let password = AttemptAuthentication::Local {
        method: "opaque",
        assurance: implied_auth_level("opaque", true, false),
        amr: &amr,
    };
    let passkey = AttemptAuthentication::Local {
        method: "webauthn",
        assurance: implied_auth_level("webauthn", true, false),
        amr: &amr,
    };
    for attempt in [
        AttemptAuthentication::Accepted(&evidence),
        password,
        passkey,
    ] {
        let refused = judged(&host, ProfileId::generate(), attempt).await;
        assert!(matches!(
            refused,
            Err(Refused(SignInRefusal::StepUpAfterAnomaly("new_device_ip")))
        ));
    }
}

/// A policy that passes a new device admits a single factor and keeps the
/// sign-in visible: the event is recorded, as the refused one's would be.
#[tokio::test]
async fn a_passed_new_device_is_admitted_and_recorded() {
    let (host, _) = Host::new(Vec::new());
    let mut requirements = FixedLoginPolicy::of(&SecurityPolicy::ce_default())
        .requirements(None)
        .await
        .unwrap();
    requirements.new_device = RuleReaction::Allow;
    let amr = vec!["pwd".to_owned()];
    evaluate(
        &host,
        &ProfileId::generate(),
        SignInAttempt {
            client_ip: CLIENT.parse().ok(),
            authentication: AttemptAuthentication::Local {
                method: "opaque",
                assurance: AuthLevel::Basic,
                amr: &amr,
            },
            captcha_pass: None,
            user_agent: Some("a new browser"),
        },
        &requirements,
    )
    .await
    .unwrap();
    assert_eq!(
        *host.events.lock().unwrap(),
        [("new_device_ip".to_owned(), "allow".to_owned())]
    );
}

/// A CAPTCHA answered by the admission a repeat stands on leaves the rules
/// after it in force: the address's stuffing limit is passed, and the new
/// device and address still ask for a stronger sign-in.
#[tokio::test]
async fn a_solved_captcha_does_not_pass_the_next_rule() {
    let (host, _) = Host::new(Vec::new());
    let client: IpAddr = CLIENT.parse().unwrap();
    for _ in 0..=host.anomaly.config().credential_stuffing_threshold {
        host.anomaly.record_ip_attempt(client).await.unwrap();
    }
    let requirements = FixedLoginPolicy::of(&SecurityPolicy::ce_default())
        .requirements(None)
        .await
        .unwrap();
    let amr = vec!["pwd".to_owned()];
    let refused = check(
        &host,
        &ProfileId::generate(),
        SignInAttempt {
            client_ip: Some(client),
            authentication: AttemptAuthentication::Local {
                method: "opaque",
                assurance: AuthLevel::Basic,
                amr: &amr,
            },
            captcha_pass: None,
            user_agent: Some("a new browser"),
        },
        &requirements,
        Some(client),
    )
    .await;
    assert!(matches!(
        refused,
        Err(Refused(SignInRefusal::StepUpAfterAnomaly("new_device_ip")))
    ));
}

/// Marks every address as a datacenter's.
struct Datacenter;

#[async_trait]
impl IpIntelligenceProvider for Datacenter {
    async fn classify(&self, _: IpAddr) -> Result<Option<IpClassification>, IpIntelError> {
        Ok(Some(IpClassification {
            labels: vec![IpLabel::Datacenter],
            risk_score: None,
            source: "test".to_owned(),
            expires_at: Timestamp::now() + SignedDuration::from_hours(1),
        }))
    }

    async fn refresh(&self) -> Result<(), IpIntelError> {
        Ok(())
    }

    fn source_name(&self) -> &str {
        "test"
    }
}

/// A step-up does not hide the rules after it: a second factor could
/// complete the sign-in past them, so the stricter one answers first. Here
/// the datacenter rule asks a step-up and the stuffing limit a CAPTCHA.
#[tokio::test]
async fn a_step_up_leaves_the_stricter_rule_after_it_in_force() {
    let (mut host, _) = Host::new(vec![Arc::new(Datacenter)]);
    host.anomaly.set_network_policy(NetworkPolicy {
        block_datacenter_ips: true,
        violation_reaction: NetworkViolationReaction::StepUp,
        ..NetworkPolicy::default()
    });
    let client: IpAddr = CLIENT.parse().unwrap();
    for _ in 0..=host.anomaly.config().credential_stuffing_threshold {
        host.anomaly.record_ip_attempt(client).await.unwrap();
    }
    let amr = vec!["pwd".to_owned()];
    let refused = judged(
        &host,
        ProfileId::generate(),
        AttemptAuthentication::Local {
            method: "opaque",
            assurance: AuthLevel::Basic,
            amr: &amr,
        },
    )
    .await;
    assert!(
        matches!(refused, Err(Refused(SignInRefusal::CaptchaRequired(_)))),
        "{refused:?}"
    );
}

/// With nothing stricter after it the step-up stands, under the rule that
/// asked first, and that rule's reaction is recorded once.
#[tokio::test]
async fn the_first_step_up_is_the_one_owed() {
    let (mut host, _) = Host::new(vec![Arc::new(Datacenter)]);
    host.anomaly.set_network_policy(NetworkPolicy {
        block_datacenter_ips: true,
        violation_reaction: NetworkViolationReaction::StepUp,
        ..NetworkPolicy::default()
    });
    let amr = vec!["pwd".to_owned()];
    let refused = judged(
        &host,
        ProfileId::generate(),
        AttemptAuthentication::Local {
            method: "opaque",
            assurance: AuthLevel::Basic,
            amr: &amr,
        },
    )
    .await;
    let Err(Refused(SignInRefusal::StepUpAfterAnomaly(rule))) = refused else {
        panic!("{refused:?}");
    };
    let events = host.events.lock().unwrap();
    assert_eq!(events.first().map(|(r, _)| r.as_str()), Some(rule));
    assert_eq!(events.iter().filter(|(r, _)| r == rule).count(), 1);
}

/// A rule that refuses outright is no step-up: a second factor does not pass
/// a blocklist.
#[tokio::test]
async fn a_blocklisted_address_is_refused_whatever_the_evidence() {
    let (host, _) = Host::new(vec![Arc::new(Blocklist)]);
    let evidence = accepted(AuthLevel::Critical, &["pwd", "otp"]);
    let refused = judged(
        &host,
        ProfileId::generate(),
        AttemptAuthentication::Accepted(&evidence),
    )
    .await;
    assert!(matches!(refused, Err(Refused(SignInRefusal::Refused))));
}

/// Nor a lockout.
#[tokio::test]
async fn a_lockout_holds_whatever_the_evidence() {
    let (host, _) = Host::new(Vec::new());
    let owner = ProfileId::generate();
    for _ in 0..host.anomaly.config().brute_force_max_attempts {
        host.anomaly
            .record_failed_attempt(&owner.to_string())
            .await
            .unwrap();
    }
    let evidence = accepted(AuthLevel::Critical, &["pwd", "otp"]);
    let refused = judged(&host, owner, AttemptAuthentication::Accepted(&evidence)).await;
    assert!(matches!(
        refused,
        Err(Refused(SignInRefusal::TooManyAttempts(_)))
    ));
}

// ── Second-factor budget ──────────

/// A wrong further proof is counted against the account, the address and
/// the host's own records; a right one is counted nowhere.
#[tokio::test]
async fn only_a_wrong_proof_spends_the_budget() {
    let (host, _) = Host::new(Vec::new());
    let owner = ProfileId::generate();
    let ip: IpAddr = CLIENT.parse().unwrap();
    let right = judged_within_budget(&host, &owner, Some(ip), async { Ok::<_, ()>(7) }, |_| true)
        .await
        .unwrap();
    assert_eq!(right, Ok(7));
    assert_eq!(host.failed.load(std::sync::atomic::Ordering::SeqCst), 0);

    let wrong = judged_within_budget(&host, &owner, Some(ip), async { Err::<u8, _>(()) }, |_| {
        true
    })
    .await
    .unwrap();
    assert_eq!(wrong, Err(()));
    assert_eq!(host.failed.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Every wrong one counts against the account: the limit locks it out.
    for _ in 1..host.anomaly.config().brute_force_max_attempts {
        judged_within_budget(&host, &owner, Some(ip), async { Err::<u8, _>(()) }, |_| {
            true
        })
        .await
        .unwrap()
        .unwrap_err();
    }
    assert!(
        host.anomaly
            .lockout_active(&owner.to_string())
            .await
            .unwrap()
    );
}

/// A failure that is no wrong proof (a store outage, a refused method)
/// spends nothing.
#[tokio::test]
async fn a_refusal_that_is_no_guess_spends_nothing() {
    let (host, _) = Host::new(Vec::new());
    let owner = ProfileId::generate();
    let refused =
        judged_within_budget(&host, &owner, None, async { Err::<u8, _>("outage") }, |e| {
            *e == "wrong"
        })
        .await
        .unwrap();
    assert_eq!(refused, Err("outage"));
    assert_eq!(host.failed.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A locked-out account has no proof judged at all.
#[tokio::test]
async fn a_locked_out_account_has_nothing_judged() {
    let (host, _) = Host::new(Vec::new());
    let owner = ProfileId::generate();
    for _ in 0..host.anomaly.config().brute_force_max_attempts {
        host.anomaly
            .record_failed_attempt(&owner.to_string())
            .await
            .unwrap();
    }
    let judged = std::sync::atomic::AtomicBool::new(false);
    let refused = judged_within_budget(
        &host,
        &owner,
        None,
        async {
            judged.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, ()>(())
        },
        |_| true,
    )
    .await;
    assert!(matches!(
        refused,
        Err(Refused(SignInRefusal::TooManyAttempts(_)))
    ));
    assert!(!judged.load(std::sync::atomic::Ordering::SeqCst));
}

// ── Device fingerprint ──────────

#[test]
fn test_compute_device_id_deterministic() {
    let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/120";
    let id1 = super::device_id(ua);
    let id2 = super::device_id(ua);
    assert_eq!(id1, id2, "Same UA should produce same device_id");
}

#[test]
fn test_compute_device_id_different_ua() {
    let id1 = super::device_id("Chrome/120 on Mac");
    let id2 = super::device_id("Firefox/115 on Windows");
    assert_ne!(
        id1, id2,
        "Different UAs should produce different device_ids"
    );
}

#[test]
fn test_compute_device_id_valid_uuid() {
    let id = super::device_id("test-agent");
    // Should be a valid UUID v4 format
    assert_eq!(id.get_version(), Some(uuid::Version::Random));
}

// ── Recording, CAPTCHA and the decision after a fence ──────────

/// Requirements that ask a sign-in from a new device and address for a
/// CAPTCHA and owe every password sign-in a second factor.
async fn captcha_then_factor() -> LoginRequirements {
    let mut requirements = FixedLoginPolicy::of(&SecurityPolicy::ce_default())
        .requirements(None)
        .await
        .unwrap();
    requirements.new_device = RuleReaction::RequireCaptcha;
    requirements.mfa = sid_core::models::MfaEnforcement::Required;
    requirements
}

/// A pass earned for `owner`'s sign-in from [`CLIENT`].
async fn pass_for(host: &Host, owner: ProfileId) -> String {
    let challenge = host.captcha.create_challenge();
    let subject = CaptchaSubject {
        account: owner.to_string(),
        client_ip: CLIENT.parse().ok(),
    };
    host.gate
        .asked(&challenge.challenge_id, &subject)
        .await
        .unwrap();
    host.gate
        .solved(&challenge.challenge_id)
        .await
        .unwrap()
        .unwrap()
}

// What is tested: the rules record nothing; a sign-in becomes evidence once
// its full session commits, through `record_signed_in`, once.
// Bug prevented: an admitted sign-in recorded before its commit, so one the
// commit then refused (a changed credential) still left a successful
// sign-in's trace, and one owing a factor was recorded twice.
#[tokio::test]
async fn the_rules_record_nothing_and_a_committed_sign_in_once() {
    let (host, _) = Host::new(Vec::new());
    let owner = ProfileId::generate();
    let admitted = judged(
        &host,
        owner,
        AttemptAuthentication::Accepted(&accepted(AuthLevel::Standard, &["pwd", "otp"])),
    )
    .await;
    assert!(admitted.is_ok(), "{admitted:?}");
    let refused = judged(
        &host,
        owner,
        AttemptAuthentication::Local {
            method: "opaque",
            assurance: AuthLevel::Basic,
            amr: &["pwd".to_owned()],
        },
    )
    .await;
    assert!(refused.is_err(), "a new device owes a step-up");
    assert_eq!(host.recorded.load(std::sync::atomic::Ordering::SeqCst), 0);

    record_signed_in(&host, &owner, CLIENT.parse().ok()).await;
    assert_eq!(host.recorded.load(std::sync::atomic::Ordering::SeqCst), 1);
}

// What is tested: a CAPTCHA the attempt passed stays passed when the rules
// then owe a second factor, so the same sign-in decided again after a policy
// change is not asked a CAPTCHA its spent pass can no longer answer; one
// first asked is still asked.
// Bug prevented: the owed factor's outcome carrying an empty admission,
// losing the passed CAPTCHA across the policy change.
#[cfg(feature = "keyed")]
#[tokio::test]
async fn a_passed_captcha_stays_passed_when_a_factor_is_owed() {
    let (host, _) = Host::new(Vec::new());
    let store = sid_storage::sqlite::SqliteBackend::new_in_memory()
        .await
        .unwrap();
    let owner = ProfileId::generate();
    let requirements = captcha_then_factor().await;
    let amr = vec!["pwd".to_owned()];
    let pass = pass_for(&host, owner).await;
    let attempt = |captcha_pass| SignInAttempt {
        client_ip: CLIENT.parse().ok(),
        authentication: AttemptAuthentication::Local {
            method: "opaque",
            assurance: AuthLevel::Basic,
            amr: &amr,
        },
        captcha_pass,
        user_agent: Some("a new browser"),
    };
    let rules = Rules(&host);
    let decide = |captcha_pass, judged| {
        first_factor(
            &rules,
            &store,
            &owner,
            attempt(captcha_pass),
            &requirements,
            false,
            judged,
        )
    };

    let (owed, admission) = decide(Some(pass.as_str()), Judged::Fresh)
        .await
        .expect("the CAPTCHA passed, a factor owed");
    assert!(matches!(owed, FirstFactor::AwaitsSecondFactor { .. }));
    assert!(admission.captcha_answered, "the passed CAPTCHA is kept");

    // Decided again after a policy change: the pass is spent by now.
    let (again, _) = decide(Some(pass.as_str()), Judged::Again(admission))
        .await
        .expect("the passed CAPTCHA still answers it");
    assert!(matches!(again, FirstFactor::AwaitsSecondFactor { .. }));

    // A sign-in that never passed one is still asked it.
    let asked = decide(None, Judged::Fresh).await;
    assert!(
        matches!(
            asked,
            Err(FirstFactorRefusal::Rules(SignInRefusal::CaptchaRequired(_)))
        ),
        "{asked:?}"
    );
}

// What is tested: after a fenced commit the shared decision reads the policy
// once: a changed policy decides the sign-in once more, judged again with
// what admitted it; an unchanged one, or a second fence, refuses it.
// Bug prevented: each host deciding by itself whether and how often to
// decide again.
#[cfg(feature = "keyed")]
#[tokio::test]
async fn a_fenced_commit_is_decided_once_more_only_under_a_changed_policy() {
    let base = FixedLoginPolicy::of(&SecurityPolicy::ce_default())
        .requirements(None)
        .await
        .unwrap();
    let requirements = |epoch| {
        let mut requirements = base.clone();
        requirements.fence = Some(sid_core::models::ActorFence::LoginPolicy { epoch });
        requirements
    };
    let passed = Admission {
        captcha_answered: true,
    };
    for (now, fences, expected) in [
        (2, 1, Ok("committed")),
        (1, 1, Err("fenced")),
        (2, 2, Err("fenced")),
    ] {
        let mut judgements = Vec::new();
        let outcome = decide_and_commit(
            requirements(1),
            |requirements: LoginRequirements, judged| {
                judgements.push((requirements.fence, judged));
                let committed = if judgements.len() <= fences {
                    Committed::Fenced
                } else {
                    Committed::Done("committed")
                };
                async move { Ok::<_, &str>((committed, passed)) }
            },
            || async { Ok(requirements(now)) },
            || "fenced",
        )
        .await;
        assert_eq!(outcome, expected, "policy now {now}, fences {fences}");
        let again: Vec<_> = judgements.iter().skip(1).collect();
        match now {
            1 => assert!(
                again.is_empty(),
                "an unchanged policy decides nothing again"
            ),
            _ => assert_eq!(
                again,
                [&(requirements(now).fence, Judged::Again(passed))],
                "decided once more, judged again with what admitted it"
            ),
        }
    }
}
