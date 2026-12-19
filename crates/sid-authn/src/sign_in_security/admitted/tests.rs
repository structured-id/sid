use super::*;
use jiff::SignedDuration;
use sid_core::models::ProfileId;

fn decided(kind: AdmittedKind) -> AdmittedSession<ProfileId> {
    let owner = ProfileId::generate();
    let mut probe = Session::new(owner, Some("192.0.2.7".parse().unwrap()), Timestamp::now());
    probe.assurance_level = AuthLevel::Standard;
    probe.amr = vec!["pwd".into(), "otp".into()];
    probe.external_sign_in = Some(ExternalSignIn::Upstream);
    AdmittedSession::decided(&probe, kind, None)
}

/// The owner's full session: its own lifetime and scopes, and whatever it
/// set for the authentication, which the decision replaces.
fn owners_full(owner: ProfileId, ip: Option<IpAddr>) -> Session<ProfileId> {
    let mut base = Session::new(owner, ip, Timestamp::now() + SignedDuration::from_hours(8));
    base.scopes = vec!["openid".into()];
    base.amr = vec!["forged".into()];
    base.assurance_level = AuthLevel::Critical;
    base
}

// A full admission becomes the owner's full session with the decided owner,
// address and authentication; the owner keeps only lifetime and scopes. Bug
// prevented: a delivering caller widening the authentication it records.
#[test]
fn a_full_admission_keeps_the_decided_authentication_on_the_owners_session() {
    let admitted = decided(AdmittedKind::Full);
    let owner = *admitted.owner();
    let (session, _) = admitted.into_session(owners_full);
    assert_eq!(session.profile_id, owner);
    assert!(!session.is_provisional);
    assert_eq!(session.scopes, ["openid"]);
    assert_eq!(session.amr, ["pwd", "otp"]);
    assert_eq!(session.assurance_level, AuthLevel::Standard);
    assert_eq!(session.external_sign_in, Some(ExternalSignIn::Upstream));
}

// A mailbox admission is the limited continuation whatever the owner's full
// session would be. Bug prevented: a mailbox proof delivered as a full
// session.
#[test]
fn a_mailbox_admission_never_becomes_a_full_session() {
    let (session, _) = decided(AdmittedKind::Mailbox).into_session(owners_full);
    assert!(session.is_provisional);
    assert!(!session.awaits_second_factor());
    assert!(!session.scopes.contains(&"openid".to_string()));
}

// A pending admission is the second-factor context, never a full session.
// Bug prevented: a sign-in owing its factor delivered as a full session.
#[test]
fn a_pending_admission_is_only_the_second_factor_context() {
    let kind = AdmittedKind::AwaitingSecondFactor {
        requires_anomaly_step_up: true,
    };
    let (session, _) = decided(kind).into_session(owners_full);
    assert!(session.awaits_second_factor());
    assert_eq!(session.amr, ["pwd", "otp"]);
}

// The admission holds its commit to the operation's own fence, and refuses
// two different epochs. Bug prevented: a commit under settings that moved
// between the two reads.
#[test]
fn an_admission_is_held_to_one_policy_epoch() {
    let epoch = |epoch| ActorFence::LoginPolicy { epoch };
    let first = epoch(1);
    let held = decided(AdmittedKind::Full).held_to(Some(first)).unwrap();
    assert_eq!(held.fence(), Some(first));
    assert!(held.clone().held_to(Some(first)).is_some());
    assert!(held.held_to(Some(epoch(2))).is_none());
}
