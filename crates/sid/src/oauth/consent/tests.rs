// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use sid_core::models::{ClaimSubscription, ClaimType};

fn requests() -> Vec<ClaimRequest> {
    let mut email = ClaimRequest::required("email", ClaimType::Data);
    email.subscription = ClaimSubscription::Required;
    let mut phone = ClaimRequest::optional("phone", ClaimType::Data);
    phone.subscription = ClaimSubscription::Preferred;
    vec![email, phone]
}

/// What the review of [`requests`] showed: both claims with a value.
fn shown() -> Vec<(String, Option<DisclosedValue>)> {
    vec![
        (
            "email".into(),
            Some(DisclosedValue {
                value: "alice@sid.example.com".into(),
                verified: Some(true),
            }),
        ),
        (
            "phone".into(),
            Some(DisclosedValue {
                value: "+380501234567".into(),
                verified: Some(false),
            }),
        ),
    ]
}

/// An approval names each requested claim once, with a sharing it admits;
/// the claim's type comes from the registration and its value from the
/// review, never from the browser. A claim not shared carries no value.
#[test]
fn choices_follow_the_registered_requests() {
    let (choices, absent) = reviewed_choices(
        &requests(),
        &shown(),
        &[],
        vec![
            ("phone".into(), ClaimSharing::None),
            ("email".into(), ClaimSharing::Subscribed),
        ],
    )
    .unwrap();
    assert!(absent.is_empty());
    assert_eq!(choices.len(), 2);
    assert_eq!(choices[0].name, "email");
    assert_eq!(choices[0].sharing, ClaimSharing::Subscribed);
    assert_eq!(choices[0].claim_type, ClaimType::Data);
    assert_eq!(
        choices[0].disclosed.as_ref().map(|d| d.value.as_str()),
        Some("alice@sid.example.com")
    );
    assert_eq!(choices[1].sharing, ClaimSharing::None);
    assert!(choices[1].disclosed.is_none());
}

/// A claim the Profile holds no value for can only be left unshared: an
/// approval sharing it is refused, naming it.
#[test]
fn a_claim_without_a_value_cannot_be_shared() {
    let mut shown = shown();
    shown[1].1 = None;
    let refused = reviewed_choices(
        &requests(),
        &shown,
        &[],
        vec![
            ("email".into(), ClaimSharing::Subscribed),
            ("phone".into(), ClaimSharing::Static),
        ],
    )
    .err()
    .map(|e| e.to_string());
    assert!(refused.unwrap().contains("phone"));
}

/// A claim asked with a verification its evidence owner cannot prove is
/// treated as one without a value, though the Profile holds it: it can only
/// be left unshared, and leaving it so is its absence, never a refusal,
/// while the other claims are decided as usual. Bug prevented: an
/// unavailable confirmation recorded as refused, which a later entry would
/// read as the holder's decision.
#[test]
fn an_unprovable_verification_is_absent_not_refused() {
    let unavailable = ["phone".to_owned()];
    let (choices, absent) = reviewed_choices(
        &requests(),
        &shown(),
        &unavailable,
        vec![
            ("email".into(), ClaimSharing::Subscribed),
            ("phone".into(), ClaimSharing::None),
        ],
    )
    .unwrap();
    assert_eq!(absent, ["phone"]);
    assert_eq!(choices.len(), 1);
    assert_eq!(choices[0].name, "email");
    assert!(
        reviewed_choices(
            &requests(),
            &shown(),
            &unavailable,
            vec![
                ("email".into(), ClaimSharing::Subscribed),
                ("phone".into(), ClaimSharing::Static),
            ],
        )
        .is_err(),
        "an unprovable verification cannot be shared"
    );
}

/// A retry matches the recorded decision only as a first submission of it
/// would have passed: exactly the reviewed claims, the client's and those
/// only the recipient's disclosure decided, each once, with the recorded
/// sharing for a recorded claim and not sharing for one the review showed
/// without a value. A missing claim, a claim the review did not show, a
/// duplicate or another sharing is no retry. Bug prevented: a repeat after a
/// lost reply changing, adding or dropping a reviewed position (a value
/// shown absent included) and passing as the same decision.
#[test]
fn a_retry_matches_only_the_recorded_decision() {
    let mut shown = shown();
    shown[1].1 = None;
    let submitted = |given: &[(&str, ClaimSharing)]| SubmittedDecision::Approve {
        choices: given
            .iter()
            .map(|(name, sharing)| ((*name).to_string(), *sharing))
            .collect(),
        presented: Vec::new(),
        attested: Vec::new(),
        link_invitation: false,
    };
    let first = [
        ("email", ClaimSharing::Subscribed),
        ("phone", ClaimSharing::None),
    ];
    // The review also showed the given name, decided only by the
    // recipient's approved disclosure: shared, as part of its replacement.
    let given_name = sid_core::models::ClaimChoice {
        name: "given_name".into(),
        claim_type: sid_core::models::consent::ClaimType::Data,
        sharing: ClaimSharing::Static,
        disclosed: None,
        requires_verification: false,
    };
    let (choices, mut absent) = reviewed_choices(
        &requests(),
        &shown,
        &[],
        first.iter().map(|(n, s)| ((*n).to_string(), *s)).collect(),
    )
    .unwrap();
    assert_eq!(absent, ["phone"], "the phone was shown without a value");
    // The disclosure also showed a middle name without a value.
    absent.push("middle_name".into());
    let recorded = AuthorizationDecision::Approve {
        choices,
        disclosed_only: vec![given_name],
        absent,
        presented: Vec::new(),
        attested: Vec::new(),
        invitation: InvitationDecision::Declined,
    };
    let same = |given: &[(&str, ClaimSharing)]| same_choices(&recorded, &submitted(given));
    let whole = [
        ("email", ClaimSharing::Subscribed),
        ("phone", ClaimSharing::None),
        ("given_name", ClaimSharing::Static),
        ("middle_name", ClaimSharing::None),
    ];

    assert!(same(&whole));
    assert!(same(&[
        ("middle_name", ClaimSharing::None),
        ("given_name", ClaimSharing::Static),
        ("phone", ClaimSharing::None),
        ("email", ClaimSharing::Subscribed),
    ]));
    assert!(!same(&[("email", ClaimSharing::Subscribed)]));
    // The disclosure's own claim is part of the decision: leaving it out or
    // deciding it otherwise is no repeat.
    assert!(!same(&[
        ("email", ClaimSharing::Subscribed),
        ("phone", ClaimSharing::None),
        ("middle_name", ClaimSharing::None),
    ]));
    assert!(!same(&[
        ("email", ClaimSharing::Subscribed),
        ("phone", ClaimSharing::None),
        ("given_name", ClaimSharing::None),
        ("middle_name", ClaimSharing::None),
    ]));
    // A position shown without a value is part of it too: left out, it is
    // another decision, and so is one shared in its place.
    assert!(!same(&[
        ("email", ClaimSharing::Subscribed),
        ("phone", ClaimSharing::None),
        ("given_name", ClaimSharing::Static),
    ]));
    assert!(!same(&[
        ("email", ClaimSharing::Subscribed),
        ("phone", ClaimSharing::None),
        ("given_name", ClaimSharing::Static),
        ("middle_name", ClaimSharing::Static),
    ]));
    // A claim the review never showed is no repeat, even unshared.
    assert!(!same(&[
        ("email", ClaimSharing::Subscribed),
        ("phone", ClaimSharing::None),
        ("given_name", ClaimSharing::Static),
        ("middle_name", ClaimSharing::None),
        ("name", ClaimSharing::None),
    ]));
    assert!(!same(&[
        ("email", ClaimSharing::Subscribed),
        ("email", ClaimSharing::None),
        ("phone", ClaimSharing::None),
        ("given_name", ClaimSharing::Static),
        ("middle_name", ClaimSharing::None),
    ]));
    assert!(!same(&[
        ("email", ClaimSharing::Subscribed),
        ("phone", ClaimSharing::Static),
        ("given_name", ClaimSharing::Static),
        ("middle_name", ClaimSharing::None),
    ]));
    assert!(!same(&[
        ("email", ClaimSharing::Static),
        ("phone", ClaimSharing::None),
        ("given_name", ClaimSharing::Static),
        ("middle_name", ClaimSharing::None),
    ]));
    assert!(!same_choices(&recorded, &SubmittedDecision::Deny));
    // Accepting the invitation the holder declined is another decision.
    let mut accepting = submitted(&whole);
    if let SubmittedDecision::Approve {
        link_invitation, ..
    } = &mut accepting
    {
        *link_invitation = true;
    }
    assert!(!same_choices(&recorded, &accepting));
}

/// Claims the scopes ask for (OIDC Core 1.0 §5.4) join the review as
/// voluntary without updates, after the client's registered requests, which
/// keep their own terms; `openid` alone asks for none, and a claim disclosed
/// before is reviewed again (consent-flow.md, OIDC scope requests).
#[test]
fn the_review_covers_registered_scope_and_earlier_claims() {
    let registered = requests();
    let scopes: Vec<String> = ["openid", "profile", "email"].map(String::from).into();
    let mut held =
        sid_core::models::ConsentRecord::new(sid_core::models::ProfileId::generate(), "rp");
    held.grant_claim(
        "nickname",
        ClaimType::Data,
        sid_core::models::ConsentMode::Static,
    );
    held.as_requested().unwrap().grant();

    let requests =
        sid_core::models::consent::review_requests(&registered, &scopes, held_grants(Some(&held)));
    let names: Vec<&str> = requests.iter().map(|r| r.claim_name.as_str()).collect();
    assert_eq!(
        names,
        [
            "email",
            "phone",
            "name",
            "given_name",
            "family_name",
            "middle_name",
            "preferred_username",
            "nickname"
        ]
    );
    // The registered email keeps its terms.
    assert_eq!(requests[0].level, ClaimLevel::Required);
    assert_eq!(requests[2].level, ClaimLevel::Optional);
    assert_eq!(requests[2].subscription, ClaimSubscription::None);
    assert_eq!(
        sid_core::models::consent::review_requests(&registered, &["openid".into()], &[]).len(),
        2
    );
}

/// A choice the review did not offer, a missing claim, a repeated one and a
/// claim the client never asked for are refused, naming the claim: an
/// approval cannot broaden or reinterpret the reviewed request
/// (consent-flow.md, submit a decision).
#[test]
fn choices_outside_the_review_are_refused() {
    let refused = |submitted: Vec<(&str, ClaimSharing)>| {
        reviewed_choices(
            &requests(),
            &shown(),
            &[],
            submitted
                .into_iter()
                .map(|(n, s)| (n.to_owned(), s))
                .collect(),
        )
        .err()
        .map(|e| e.to_string())
    };
    // A required subscription admits only updates.
    assert!(
        refused(vec![
            ("email", ClaimSharing::Static),
            ("phone", ClaimSharing::None)
        ])
        .unwrap()
        .contains("email")
    );
    // A required claim cannot be left unshared in an approval.
    assert!(
        refused(vec![
            ("email", ClaimSharing::None),
            ("phone", ClaimSharing::None)
        ])
        .is_some()
    );
    // Missing phone.
    assert!(
        refused(vec![("email", ClaimSharing::Subscribed)])
            .unwrap()
            .contains("phone")
    );
    // A claim the client did not ask for.
    assert!(
        refused(vec![
            ("email", ClaimSharing::Subscribed),
            ("phone", ClaimSharing::None),
            ("address", ClaimSharing::Static)
        ])
        .unwrap()
        .contains("address")
    );
    // Repeated email.
    assert!(
        refused(vec![
            ("email", ClaimSharing::Subscribed),
            ("email", ClaimSharing::Subscribed),
            ("phone", ClaimSharing::None)
        ])
        .is_some()
    );
}

/// The review offers exactly the choices a request admits.
#[test]
fn allowed_sharing_is_what_the_request_admits() {
    let r = requests();
    assert_eq!(allowed_sharing(&r[0], true), vec![ClaimSharing::Subscribed]);
    assert_eq!(
        allowed_sharing(&r[1], true),
        vec![
            ClaimSharing::None,
            ClaimSharing::Static,
            ClaimSharing::Subscribed
        ]
    );
    // Without a value: only not sharing, and nothing for a required claim.
    assert_eq!(allowed_sharing(&r[1], false), vec![ClaimSharing::None]);
    assert!(allowed_sharing(&r[0], false).is_empty());
}

/// The browser's page binds a review to the session's CSRF token, and a
/// session without one (not signed in through the browser) reviews nothing
/// there; an embedding host in the same process reviews with a key of its
/// own session, never another session's and never the browser's token.
#[test]
fn the_review_key_follows_who_presents_it() {
    let expires = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let mut session: Session = Session::new(sid_core::models::ProfileId::generate(), None, expires);
    assert!(Interaction::Browser.key(&session).is_none());

    let in_process = Interaction::InProcess
        .key(&session)
        .expect("an in-process key");
    assert!(Interaction::InProcess.key(&session) == Some(in_process));
    let other: Session = Session::new(session.profile_id, None, expires);
    assert!(Interaction::InProcess.key(&other) != Some(in_process));

    let token = BrowserCsrfToken::from_bytes([7; 32]);
    session.browser_csrf = Some(token);
    assert!(Interaction::Browser.key(&session) == Some(token));
    assert!(Interaction::InProcess.key(&session) == Some(in_process));
}

// A registered request states a reason exactly for a demanded claim, as the
// site's signed request carries it: a reason on a required or optional claim
// is refused at registration, never kept to make every federated entry for
// that claim invalid. Bug prevented: a client registered with an explained
// optional claim whose every federated sign-in the issuer then refuses.
#[test]
fn a_reason_is_registered_only_for_a_demanded_claim() {
    let request =
        |level: common::ClaimRequestLevel, justification: Option<&str>| common::ClaimRequest {
            name: "email".into(),
            level: level as i32,
            subscription: common::ClaimSubscription::None as i32,
            r#type: common::ClaimType::Data as i32,
            justification: justification.map(str::to_owned),
            requires_verification: false,
        };
    for level in [
        common::ClaimRequestLevel::Required,
        common::ClaimRequestLevel::Optional,
    ] {
        assert!(
            claim_requests_from_wire(vec![request(level, Some("to reach you"))]).is_err(),
            "{level:?}"
        );
        assert!(claim_requests_from_wire(vec![request(level, None)]).is_ok());
    }
    let demanded = claim_requests_from_wire(vec![request(
        common::ClaimRequestLevel::Demanded,
        Some("to reach you"),
    )])
    .unwrap();
    assert_eq!(demanded[0].justification.as_deref(), Some("to reach you"));
    assert!(
        claim_requests_from_wire(vec![request(common::ClaimRequestLevel::Demanded, None)]).is_err()
    );
}

// A client may require a value's verification only for a data claim: it is
// registered as stated; an attestation claim, a verification alone, refuses
// it. Bug prevented: the requirement dropped at registration, so the value is
// later presented without the verification the site needs, or a request the
// site's signed request cannot state accepted.
#[test]
fn a_verification_is_required_only_of_a_value() {
    let request = |kind: common::ClaimType| common::ClaimRequest {
        name: "email".into(),
        level: common::ClaimRequestLevel::Required as i32,
        subscription: common::ClaimSubscription::None as i32,
        r#type: kind as i32,
        justification: None,
        requires_verification: true,
    };
    let registered = claim_requests_from_wire(vec![request(common::ClaimType::Data)]).unwrap();
    assert!(registered[0].requires_verification);
    assert!(claim_requests_from_wire(vec![request(common::ClaimType::Attestation)]).is_err());
}
