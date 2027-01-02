use super::*;
use jiff::SignedDuration;
use sid_core::models::ProfileId;
use sid_core::models::session::Elevation;

fn requirements(min_acr: AuthLevel, enforcement: EnforcementMode) -> LoginRequirements {
    LoginRequirements {
        min_acr,
        required_amr: BTreeSet::new(),
        max_authentication_age: None,
        enforcement,
        new_device: RuleReaction::StepUp,
        fence: None,
        mfa: MfaEnforcement::Optional,
        passkey_satisfies_mfa: true,
        account_protection: AuthLevel::Basic,
        passkey_enrollment: false,
    }
}

/// What is tested: a policy requiring a passkey asks every authentication
/// of an account without an active one to register it, whatever the
/// authentication: the requirement is the account's, so a further factor
/// does not meet it and `only_enrollment` names it as the one left.
/// Bug prevented: a password plus TOTP sign-in reaching a full session
/// although the policy requires the account to hold a passkey first.
#[test]
fn a_required_passkey_is_owed_until_the_account_holds_one() {
    let mut r = requirements(AuthLevel::Basic, EnforcementMode::Hard);
    r.passkey_enrollment = true;
    let password = session(AuthLevel::Basic, &["pwd"], SignedDuration::ZERO);
    let decision = r.decide(&password, Timestamp::now());
    let LoginDecision::StepUp(unmet) = decision else {
        panic!("{decision:?}");
    };
    assert!(unmet.only_enrollment() && !unmet.is_empty());
    // A factor is weighed on the authentication only: TOTP stays offered,
    // so the sign-in is not left without a step that leads to the
    // enrollment.
    assert!(r.met_with(&password, AuthLevel::Standard, "otp", Timestamp::now()));
    // With MFA required too, a password owes both, and TOTP leaves only the
    // enrollment.
    r.mfa = MfaEnforcement::Required;
    let LoginDecision::StepUp(unmet) = r.decide(&password, Timestamp::now()) else {
        panic!("a password meets no MFA");
    };
    assert!(!unmet.only_enrollment());
    let with_otp = session(AuthLevel::Standard, &["pwd", "otp"], SignedDuration::ZERO);
    let LoginDecision::StepUp(unmet) = r.decide(&with_otp, Timestamp::now()) else {
        panic!("TOTP registers no passkey");
    };
    assert!(unmet.only_enrollment());
}

/// What is tested: of two sign-ins another issuer's evidence admitted, the
/// one of a received identity owes no passkey registration here, and the one
/// of an own Profile does; the methods are required of both. Bug prevented:
/// the requirement dropped by the way in, so an own Profile got a full
/// session without the passkey its policy asks.
#[tokio::test]
async fn the_account_decides_whether_an_admitted_sign_in_owes_a_passkey() {
    use sid_core::models::{AuditEntry, MutationContext, Profile, ProfileType};
    use sid_plugin::StorageBackend as _;
    let storage = sid_storage::sqlite::SqliteBackend::new_in_memory()
        .await
        .unwrap();
    let ctx = || -> MutationContext { AuditEntry::system("test", "login_policy").into() };
    let mut r = requirements(AuthLevel::Basic, EnforcementMode::Hard);
    r.passkey_enrollment = true;
    r.required_amr.insert("otp".to_string());
    let mut admitted = session(AuthLevel::Basic, &["pwd"], SignedDuration::ZERO);
    admitted.external_sign_in = Some(sid_core::models::ExternalSignIn::Federated);
    for (kind, owes) in [
        (ProfileType::Federated, false),
        (ProfileType::Corporate, true),
    ] {
        let mut profile = Profile::new(owes.then_some("own"));
        profile.profile_type = kind;
        storage.create_profile(&profile, ctx()).await.unwrap();
        let of_account = r.clone().for_profile(&storage, profile.id).await.unwrap();
        let LoginDecision::StepUp(unmet) = of_account.decide(&admitted, Timestamp::now()) else {
            panic!("{kind}: the admitted sign-in still owes its methods");
        };
        assert_eq!(unmet.amr, ["otp"], "{kind}");
        assert_eq!(unmet.passkey_enrollment, owes, "{kind}");
    }
}

/// What is tested: the account's active passkey meets the enrollment
/// requirement and a revoked one does not; the fixed source requires it
/// only under the `required` prompt mode.
/// Bug prevented: a revoked passkey letting an account without a working
/// one through a policy that requires one.
#[tokio::test]
async fn an_active_passkey_meets_the_enrollment_requirement() {
    use sid_core::models::credential::CredentialStatus;
    use sid_core::models::{AuditEntry, Credential, CredentialType, MutationContext, Profile};
    use sid_plugin::StorageBackend as _;
    let storage = sid_storage::sqlite::SqliteBackend::new_in_memory()
        .await
        .unwrap();
    let ctx = || -> MutationContext { AuditEntry::system("test", "login_policy").into() };
    let profile = Profile::new(Some("alice"));
    storage.create_profile(&profile, ctx()).await.unwrap();
    let owner = profile.id;
    let mut r = requirements(AuthLevel::Basic, EnforcementMode::Hard);
    r.passkey_enrollment = true;
    assert!(
        r.clone()
            .for_account(&storage, owner)
            .await
            .unwrap()
            .passkey_enrollment
    );

    let mut revoked = Credential::new(owner, CredentialType::WebAuthn, vec![1u8], None);
    revoked.status = CredentialStatus::Revoked;
    storage.create_credential(&revoked, ctx()).await.unwrap();
    assert!(
        r.clone()
            .for_account(&storage, owner)
            .await
            .unwrap()
            .passkey_enrollment
    );

    let active = Credential::new(owner, CredentialType::WebAuthn, vec![2u8], None);
    storage.create_credential(&active, ctx()).await.unwrap();
    assert!(
        !r.for_account(&storage, owner)
            .await
            .unwrap()
            .passkey_enrollment
    );

    let mut policy = SecurityPolicy::ce_default();
    assert!(
        !FixedLoginPolicy::of(&policy)
            .requirements(None)
            .await
            .unwrap()
            .passkey_enrollment
    );
    policy.passkey_prompt.mode = sid_core::models::security_policy::PasskeyPromptMode::Required;
    assert!(
        FixedLoginPolicy::of(&policy)
            .requirements(None)
            .await
            .unwrap()
            .passkey_enrollment
    );
}

// Regression: a policy requiring MFA asks a password-only authentication to
// step up to standard assurance, however low its own minimum and with no
// method required; optional MFA does not.
#[test]
fn required_mfa_needs_standard_whatever_the_minimum() {
    let password = session(AuthLevel::Basic, &["pwd"], SignedDuration::ZERO);
    let mut r = requirements(AuthLevel::Basic, EnforcementMode::Hard);
    r.mfa = MfaEnforcement::Required;
    assert_eq!(
        r.decide(&password, Timestamp::now()),
        LoginDecision::StepUp(Unmet {
            acr: Some(AuthLevel::Standard),
            ..Unmet::default()
        })
    );
    let with_otp = session(AuthLevel::Standard, &["pwd", "otp"], SignedDuration::ZERO);
    assert!(matches!(
        r.decide(&with_otp, Timestamp::now()),
        LoginDecision::Allow { .. }
    ));
    r.mfa = MfaEnforcement::Optional;
    assert!(matches!(
        r.decide(&password, Timestamp::now()),
        LoginDecision::Allow { .. }
    ));
}

// Regression: under audit enforcement a further factor that meets the
// account's protection completes a sign-in whose policy part stays unmet
// (a higher level, another method): that part is audited, not required.
#[test]
fn a_factor_meeting_the_protection_completes_an_audited_sign_in() {
    let password = session(AuthLevel::Basic, &["pwd"], SignedDuration::ZERO);
    let mut r = requirements(AuthLevel::Elevated, EnforcementMode::Audit);
    r.required_amr.insert("hwk".into());
    r.account_protection = AuthLevel::Standard;
    assert!(matches!(
        r.decide(&password, Timestamp::now()),
        LoginDecision::StepUp(_)
    ));
    assert!(r.met_with(&password, AuthLevel::Standard, "otp", Timestamp::now()));
    r.enforcement = EnforcementMode::Hard;
    assert!(!r.met_with(&password, AuthLevel::Standard, "otp", Timestamp::now()));
}

// Regression: an account's enabled protection is required of its sign-in
// under optional MFA and is not waived by audit enforcement, which still
// waives the policy's own unmet requirements.
#[test]
fn enabled_account_protection_is_not_waived() {
    let password = session(AuthLevel::Basic, &["pwd"], SignedDuration::ZERO);
    let mut r = requirements(AuthLevel::Basic, EnforcementMode::Audit);
    r.account_protection = AuthLevel::Standard;
    assert_eq!(
        r.decide(&password, Timestamp::now()),
        LoginDecision::StepUp(Unmet {
            acr: Some(AuthLevel::Standard),
            ..Unmet::default()
        })
    );
    let with_otp = session(AuthLevel::Standard, &["pwd", "otp"], SignedDuration::ZERO);
    assert!(matches!(
        r.decide(&with_otp, Timestamp::now()),
        LoginDecision::Allow { .. }
    ));
    let mut policy_only = requirements(AuthLevel::Standard, EnforcementMode::Audit);
    policy_only.account_protection = AuthLevel::Basic;
    assert!(matches!(
        policy_only.decide(&password, Timestamp::now()),
        LoginDecision::Allow { .. }
    ));
}

/// A session authenticated `ago` before now at `level` with `amr`.
fn session(level: AuthLevel, amr: &[&str], ago: SignedDuration) -> Session {
    let mut session = Session::new(
        ProfileId::generate(),
        None,
        Timestamp::now() + SignedDuration::from_hours(24),
    );
    session.assurance_level = level;
    session.amr = amr.iter().map(|m| (*m).to_string()).collect();
    session.authenticated_at = Timestamp::now() - ago;
    session
}

fn client(
    required_acr: Option<AuthLevel>,
    required_amr: &[&str],
    mode: EnforcementMode,
) -> OAuth2Client {
    let now = Timestamp::now();
    let app = sid_core::models::Application {
        id: sid_core::models::ApplicationId::generate(),
        project_id: sid_core::models::ProjectId::SYSTEM,
        name: "Orders web".into(),
        system: None,
        operated_by_organization: false,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let mut client = crate::test_support::client_of(&app, sid_core::models::OrgId::generate());
    client.required_acr = required_acr;
    client.required_amr = required_amr.iter().map(|m| (*m).to_string()).collect();
    client.enforcement_mode = mode;
    client
}

// A Basic requirement admits a Basic authentication, under hard enforcement
// too.
#[test]
fn a_met_requirement_allows() {
    let r = requirements(AuthLevel::Basic, EnforcementMode::Hard);
    let decision = r.decide(
        &session(AuthLevel::Basic, &["pwd"], SignedDuration::ZERO),
        Timestamp::now(),
    );
    assert_eq!(
        decision,
        LoginDecision::Allow {
            audited: Unmet::default()
        }
    );
}

// Below the level asks to step up to it, under soft and hard enforcement;
// audit allows and reports what was unmet.
#[test]
fn a_lower_level_steps_up_unless_audited() {
    let s = session(AuthLevel::Basic, &["pwd"], SignedDuration::ZERO);
    let unmet = Unmet {
        acr: Some(AuthLevel::Standard),
        ..Unmet::default()
    };
    for mode in [EnforcementMode::Soft, EnforcementMode::Hard] {
        assert_eq!(
            requirements(AuthLevel::Standard, mode).decide(&s, Timestamp::now()),
            LoginDecision::StepUp(unmet.clone()),
            "{mode:?}"
        );
    }
    assert_eq!(
        requirements(AuthLevel::Standard, EnforcementMode::Audit).decide(&s, Timestamp::now()),
        LoginDecision::Allow { audited: unmet }
    );
}

// Regression guard: a missing method is named as a method, not folded into a
// level; a Basic requirement with a required method refuses a Basic
// authentication without it.
#[test]
fn a_missing_method_is_named() {
    let mut r = requirements(AuthLevel::Basic, EnforcementMode::Hard);
    r.required_amr.insert("hwk".into());
    let decision = r.decide(
        &session(AuthLevel::Basic, &["pwd"], SignedDuration::ZERO),
        Timestamp::now(),
    );
    assert_eq!(
        decision,
        LoginDecision::StepUp(Unmet {
            amr: vec!["hwk".into()],
            ..Unmet::default()
        })
    );
    let with_it = session(AuthLevel::Basic, &["pwd", "hwk"], SignedDuration::ZERO);
    assert!(matches!(
        r.decide(&with_it, Timestamp::now()),
        LoginDecision::Allow { .. }
    ));
}

// Regression guard: an authentication older than the age bound is named as
// too old, counted from when it happened; one within it passes. A Basic level
// does not hide it.
#[test]
fn an_old_authentication_is_named() {
    let mut r = requirements(AuthLevel::Basic, EnforcementMode::Hard);
    r.max_authentication_age = Some(Duration::from_secs(300));
    let old = session(AuthLevel::Basic, &["pwd"], SignedDuration::from_secs(600));
    assert_eq!(
        r.decide(&old, Timestamp::now()),
        LoginDecision::StepUp(Unmet {
            max_authentication_age: Some(Duration::from_secs(300)),
            ..Unmet::default()
        })
    );
    let recent = session(AuthLevel::Basic, &["pwd"], SignedDuration::from_secs(60));
    assert!(matches!(
        r.decide(&recent, Timestamp::now()),
        LoginDecision::Allow { .. }
    ));
}

// Regression guard: an authentication time in the future proves no age and
// fails an age bound instead of passing it.
#[test]
fn a_future_authentication_time_fails_an_age_bound() {
    let mut r = requirements(AuthLevel::Basic, EnforcementMode::Hard);
    r.max_authentication_age = Some(Duration::from_secs(300));
    let future = session(AuthLevel::Basic, &["pwd"], SignedDuration::from_secs(-120));
    assert!(matches!(
        r.decide(&future, Timestamp::now()),
        LoginDecision::StepUp(_)
    ));
}

// A step-up counts while it lasts; once lapsed, a requirement that needs it
// asks for a step-up again.
#[test]
fn a_lapsed_step_up_no_longer_counts() {
    let r = requirements(AuthLevel::Elevated, EnforcementMode::Hard);
    let mut s = session(AuthLevel::Standard, &["pwd", "otp"], SignedDuration::ZERO);
    s.elevation = Some(Elevation {
        level: AuthLevel::Elevated,
        until: Timestamp::now() + SignedDuration::from_mins(5),
    });
    assert!(matches!(
        r.decide(&s, Timestamp::now()),
        LoginDecision::Allow { .. }
    ));
    s.elevation = Some(Elevation {
        level: AuthLevel::Elevated,
        until: Timestamp::now() - SignedDuration::from_secs(1),
    });
    assert!(matches!(
        r.decide(&s, Timestamp::now()),
        LoginDecision::StepUp(_)
    ));
}

// The client and the request only strengthen: a higher level, more methods,
// a harder enforcement; a weaker client value changes nothing.
#[test]
fn the_client_and_request_only_strengthen() {
    let base = requirements(AuthLevel::Standard, EnforcementMode::Hard);
    let weaker = base.clone().with_client(
        &client(Some(AuthLevel::Basic), &[], EnforcementMode::Audit),
        Some(AuthLevel::Basic),
    );
    assert_eq!(weaker.min_acr, AuthLevel::Standard);
    assert_eq!(weaker.enforcement, EnforcementMode::Hard);

    let stricter = requirements(AuthLevel::Basic, EnforcementMode::Audit).with_client(
        &client(Some(AuthLevel::Standard), &["hwk"], EnforcementMode::Hard),
        Some(AuthLevel::Elevated),
    );
    assert_eq!(stricter.min_acr, AuthLevel::Elevated);
    assert_eq!(stricter.enforcement, EnforcementMode::Hard);
    assert!(stricter.required_amr.contains("hwk"));
}

// A local authentication completing now meets any authentication-age bound,
// however short: it is dated at the decision's own instant, not at a later
// one that would read as an authentication from the future.
#[test]
fn a_local_authentication_completing_now_meets_an_age_bound() {
    let r = LoginRequirements {
        max_authentication_age: Some(Duration::from_secs(1)),
        ..requirements(AuthLevel::Basic, EnforcementMode::Hard)
    };
    let now = Timestamp::now();
    let probe = local_authentication(
        ProfileId::generate(),
        AuthLevel::Basic,
        &["pwd".to_string()],
        now,
    );
    assert_eq!(probe.authenticated_at, now);
    assert_eq!(
        r.decide(&probe, now),
        LoginDecision::Allow {
            audited: Unmet::default()
        }
    );
}

// The fixed source states the baseline policy's requirements for every
// application, with no fence.
#[tokio::test]
async fn the_fixed_source_states_its_policy() {
    let mut policy = SecurityPolicy::ce_default();
    policy.auth.min_acr = AuthLevel::Standard;
    policy.auth.required_amr = vec!["otp".into()];
    policy.enforcement.mode = EnforcementMode::Hard;
    policy.auth.mfa_enforcement = MfaEnforcement::Required;
    policy.auth.passkey_satisfies_mfa = false;
    let source = FixedLoginPolicy::of(&policy);
    for client in [None, Some("a-client")] {
        let r = source.requirements(client).await.unwrap();
        assert_eq!(r.min_acr, AuthLevel::Standard);
        assert_eq!(r.required_amr, BTreeSet::from(["otp".to_string()]));
        assert_eq!(r.max_authentication_age, None);
        assert_eq!(r.enforcement, EnforcementMode::Hard);
        assert_eq!(r.fence, None);
        assert_eq!(r.mfa, MfaEnforcement::Required);
        assert!(!r.passkey_satisfies_mfa);
        assert_eq!(r.account_protection, AuthLevel::Basic);
    }
}

// A TOTP code completes a password sign-in that the requirements ask an
// `otp` method and the Standard level of; it does not meet a requirement of
// another method or of a higher level, which the sign-in then cannot
// complete with it.
#[test]
fn a_further_factor_meets_only_what_it_provides() {
    let password = session(AuthLevel::Basic, &["pwd"], SignedDuration::ZERO);
    let now = Timestamp::now();

    let mut otp = requirements(AuthLevel::Standard, EnforcementMode::Hard);
    otp.required_amr.insert("otp".into());
    assert!(otp.met_with(&password, AuthLevel::Standard, "otp", now));

    let mut key = requirements(AuthLevel::Basic, EnforcementMode::Hard);
    key.required_amr.insert("hwk".into());
    assert!(!key.met_with(&password, AuthLevel::Standard, "otp", now));

    let elevated = requirements(AuthLevel::Elevated, EnforcementMode::Hard);
    assert!(!elevated.met_with(&password, AuthLevel::Standard, "otp", now));

    // An authentication too old stays too old after another factor.
    let mut fresh = otp.clone();
    fresh.max_authentication_age = Some(std::time::Duration::from_secs(60));
    let old = session(AuthLevel::Basic, &["pwd"], SignedDuration::from_mins(5));
    assert!(!fresh.met_with(&old, AuthLevel::Standard, "otp", now));
}
