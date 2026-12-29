use super::*;

/// Create a consent in Requested state (default from new()).
fn make_consent_requested() -> ConsentRecord {
    ConsentRecord::new(ProfileId::generate(), "site_abc_client_id")
}

/// Create a consent already granted (Active).
fn make_consent() -> ConsentRecord {
    let mut c = ConsentRecord::new(ProfileId::generate(), "site_abc_client_id");
    c.as_requested().unwrap().grant();
    c
}

fn scopes(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).to_owned()).collect()
}

/// A value of `value`, as an approval records it.
fn value(value: &str) -> DisclosedValue {
    DisclosedValue {
        value: value.into(),
        verified: None,
    }
}

/// Grant `name` in `mode` with the approved `disclosed` value, as an
/// approval leaves it.
fn share(c: &mut ConsentRecord, name: &str, kind: ClaimType, mode: ConsentMode, disclosed: &str) {
    c.grant_claim(name, kind, mode);
    if let Some(grant) = c.grants.iter_mut().find(|g| g.claim_name == name) {
        grant.disclosed = Some(value(disclosed));
    }
}

/// A claim disclosed before and left out of a new request is reviewed in the
/// form the holder decided it in, a subscribed one offered to stay
/// subscribed; a refusal stays out of the review and an explicit form in the
/// request wins. Bug prevented: a verified, subscribed email kept beside a
/// new request for the phone offered as a bare optional email without its
/// subscription, so its verification and updates were silently dropped.
#[test]
fn test_a_review_keeps_a_disclosed_claims_form() {
    let mut c = make_consent();
    share(
        &mut c,
        "email",
        ClaimType::Data,
        ConsentMode::Subscribed,
        "a@sid.example.com",
    );
    if let Some(email) = c.grants.iter_mut().find(|g| g.claim_name == "email") {
        email.requires_verification = true;
    }
    share(
        &mut c,
        "given_name",
        ClaimType::Data,
        ConsentMode::Static,
        "Ann",
    );
    c.grant_claim("family_name", ClaimType::Data, ConsentMode::Static);
    c.as_active().unwrap().revoke_claim("family_name");
    let phone = [ClaimRequest::optional("phone_number", ClaimType::Data)];
    let reviewed = review_requests(&phone, &[], &c.grants);
    let email = reviewed
        .iter()
        .find(|r| r.claim_name == "email")
        .expect("the disclosed email is reviewed");
    assert!(email.requires_verification);
    assert_eq!(email.subscription, ClaimSubscription::Preferred);
    let given = reviewed
        .iter()
        .find(|r| r.claim_name == "given_name")
        .expect("the disclosed name is reviewed");
    assert!(!given.requires_verification);
    assert_eq!(given.subscription, ClaimSubscription::None);
    assert!(!reviewed.iter().any(|r| r.claim_name == "family_name"));
    // The request's own form for a claim wins over the kept one.
    let bare_email = [ClaimRequest::optional("email", ClaimType::Data)];
    let reviewed = review_requests(&bare_email, &[], &c.grants);
    let email = reviewed.iter().find(|r| r.claim_name == "email").unwrap();
    assert!(!email.requires_verification);
}

/// A grant re-enabled from account management carries no approved value:
/// it does not cover a required claim, so the next authorization reviews it
/// rather than issue a code whose UserInfo lacks the required claim.
#[test]
fn test_covers_requires_an_approved_value() {
    let mut c = make_consent();
    let api = ResourceId::generate();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    let email = ClaimRequest::required("email", ClaimType::Data);
    assert!(!c.covers(api, &[], &[&email]));

    share(
        &mut c,
        "email",
        ClaimType::Data,
        ConsentMode::Static,
        "a@sid.example.com",
    );
    assert!(c.covers(api, &[], &[&email]));
}

/// The state of a consent is its decisions, not its revision time: a record
/// read again with its grants in another order or another `updated_at` is
/// the same state, while a withdrawn claim or another disclosed value is
/// not.
#[test]
fn test_same_state_compares_decisions_not_times() {
    let mut c = make_consent();
    share(
        &mut c,
        "name",
        ClaimType::Data,
        ConsentMode::Subscribed,
        "Alice",
    );
    share(
        &mut c,
        "email",
        ClaimType::Data,
        ConsentMode::Static,
        "a@sid.example.com",
    );

    let mut reread = c.clone();
    reread.grants.reverse();
    reread.updated_at = Timestamp::now() + jiff::SignedDuration::from_secs(5);
    assert!(c.same_state(&reread));

    let mut withdrawn = c.clone();
    withdrawn.as_active().unwrap().revoke_claim("name");
    assert!(!c.same_state(&withdrawn));

    let mut other_value = c.clone();
    other_value.grants[1].disclosed = Some(value("b@sid.example.com"));
    assert!(!c.same_state(&other_value));
}

/// A Profile edit is delivered only through subscriptions, as one complete
/// replacement: every changed field subscribed gives the new values; one
/// changed static field keeps the whole snapshot for the holder's review;
/// nothing changed delivers nothing (identity-model.md, recipient
/// disclosure).
#[test]
fn test_subscribed_delivery_replaces_the_snapshot_or_nothing() {
    let mut c = make_consent();
    share(
        &mut c,
        "name",
        ClaimType::Data,
        ConsentMode::Subscribed,
        "Alice",
    );
    share(
        &mut c,
        "email",
        ClaimType::Data,
        ConsentMode::Static,
        "a@sid.example.com",
    );
    c.grant_claim("phone_number", ClaimType::Data, ConsentMode::Static);
    c.as_active().unwrap().revoke_claim("phone_number");
    let now = |name: &str, email: &str| {
        let (name, email) = (value(name), value(email));
        move |g: &ClaimGrant| match g.claim_name.as_str() {
            "name" => Some(name.clone()),
            "email" => Some(email.clone()),
            _ => Some(value("+380501234567")),
        }
    };

    assert_eq!(
        c.subscribed_delivery(now("Alice", "a@sid.example.com")),
        None
    );

    let delivered = c
        .subscribed_delivery(now("Alicia", "a@sid.example.com"))
        .unwrap();
    assert_eq!(
        delivered,
        vec![DisclosureUpdate {
            claim_name: "name".into(),
            prior: Some(value("Alice")),
            next: Some(value("Alicia")),
        }]
    );

    assert_eq!(
        c.subscribed_delivery(now("Alicia", "b@sid.example.com")),
        None
    );
}

/// The kept disclosure of a Federated reference at `revision`, whole or a
/// part, with the given `values` (name, value).
fn admitted(
    reference: &super::super::Profile,
    revision: u64,
    complete: bool,
    values: &[(&str, &str)],
) -> super::super::admitted_disclosure::AdmittedDisclosure {
    super::super::admitted_disclosure::AdmittedDisclosure {
        local_reference: reference.id,
        revision,
        complete,
        root: [1; 32],
        assurance: 0,
        values: values
            .iter()
            .map(
                |(name, value)| super::super::admitted_disclosure::AdmittedValue {
                    schema_version: "v1".into(),
                    name: (*name).into(),
                    value: Some((*value).into()),
                    verification: None,
                    evidence: Default::default(),
                },
            )
            .collect(),
        decisions: Vec::new(),
        source: None,
    }
}

/// `claim_values` read now.
fn claim_values(
    profile: &super::super::Profile,
    email: Option<&super::super::ProfileEmail>,
    phone: Option<&super::super::ProfilePhone>,
    admitted: Option<&super::super::admitted_disclosure::AdmittedDisclosure>,
) -> ClaimValues {
    super::claim_values(profile, email, phone, admitted, jiff::Timestamp::now())
}

/// Claim values holding `values` alone, as a local Profile's are.
fn held(values: Vec<(&'static str, DisclosedValue)>) -> ClaimValues {
    ClaimValues {
        values,
        confirmed: Vec::new(),
        whole: true,
        uses: None,
    }
}

// A consent given to a client before a replacement discloses only what the
// kept snapshot still holds: after a whole replacement at the same root
// that removed the email, or kept only its confirmation, the static grant
// for the address discloses nothing; a changed address is not filled in;
// the given name the snapshot still holds stays disclosed; a part of a new
// revision supplies no value of the older one. Bug prevented: an earlier
// grant handing a removed or replaced address to UserInfo, a refresh or a
// new code after the holder withdrew it.
#[test]
fn test_a_consent_discloses_only_what_the_kept_snapshot_holds() {
    let mut reference = super::super::Profile::new(None::<&str>);
    reference.profile_type = super::super::ProfileType::Federated;
    let address = "alice@sid.example.com";
    let mut consent = ConsentRecord::new(reference.id, "app");
    consent.status = ConsentStatus::Active;
    for (name, value) in [("email", address), ("given_name", "Alice")] {
        let mut grant = ClaimGrant::new(consent.id, name, ClaimType::Data, ConsentMode::Static);
        grant.disclosed = Some(DisclosedValue {
            value: value.into(),
            verified: None,
        });
        consent.grants.push(grant);
    }
    let disclosed = |held: &ConsentRecord, name: &str| {
        held.grants
            .iter()
            .find(|g| g.claim_name == name)
            .and_then(|g| g.disclosed.clone())
            .map(|d| d.value)
    };
    // Unchanged: both stay.
    let same = claim_values(
        &reference,
        None,
        None,
        Some(&admitted(
            &reference,
            1,
            true,
            &[("email", address), ("given_name", "Alice")],
        )),
    );
    let held = consent.within(&same);
    assert_eq!(disclosed(&held, "email").as_deref(), Some(address));
    assert_eq!(disclosed(&held, "given_name").as_deref(), Some("Alice"));
    // The email removed by a whole replacement at the same root.
    let removed = claim_values(
        &reference,
        None,
        None,
        Some(&admitted(&reference, 2, true, &[("given_name", "Alice")])),
    );
    let held = consent.within(&removed);
    assert_eq!(disclosed(&held, "email"), None);
    assert_eq!(disclosed(&held, "given_name").as_deref(), Some("Alice"));
    // A changed address is not filled in for the static grant.
    let changed = claim_values(
        &reference,
        None,
        None,
        Some(&admitted(
            &reference,
            2,
            true,
            &[("email", "bob@sid.example.com"), ("given_name", "Alice")],
        )),
    );
    assert_eq!(disclosed(&consent.within(&changed), "email"), None);
    // A part of a newer revision that does not show the email supplies no
    // value of the older revision.
    let part = claim_values(
        &reference,
        None,
        None,
        Some(&admitted(&reference, 3, false, &[("given_name", "Alice")])),
    );
    assert_eq!(disclosed(&consent.within(&part), "email"), None);
    // Nothing is written: the committed consent is unchanged.
    assert_eq!(disclosed(&consent, "email").as_deref(), Some(address));
}

// A grant approved for the address alone keeps it when the same revision
// later gains the source's confirmation of that address: the grant stays as
// approved, without the confirmation and without a new review. A grant
// that stated a verification loses its value once that verification no
// longer stands. Bug prevented: a second proof of the same address taking
// the address away from a client that was given it.
#[test]
fn test_a_gained_verification_keeps_a_grant_as_approved() {
    use super::super::admitted_disclosure::{AdmittedValue, AdmittedVerification};
    let mut reference = super::super::Profile::new(None::<&str>);
    reference.profile_type = super::super::ProfileType::Federated;
    let address = "alice@sid.example.com";
    let now = jiff::Timestamp::now().as_second();
    let verified_email = |verified: bool| {
        let mut kept = admitted(&reference, 1, true, &[]);
        kept.values = vec![AdmittedValue {
            schema_version: "v1".into(),
            name: "email".into(),
            value: Some(address.into()),
            verification: verified.then(|| AdmittedVerification {
                method: "email_code".into(),
                assurance_level: "basic".into(),
                verified_at: now - 60,
                valid_until: None,
            }),
            evidence: Default::default(),
        }];
        claim_values(&reference, None, None, Some(&kept))
    };
    let consent_with = |verified: Option<bool>| {
        let mut consent = ConsentRecord::new(reference.id, "x");
        consent.status = ConsentStatus::Active;
        let mut grant = ClaimGrant::new(consent.id, "email", ClaimType::Data, ConsentMode::Static);
        grant.disclosed = Some(DisclosedValue {
            value: address.into(),
            verified,
        });
        consent.grants.push(grant);
        consent
    };
    let disclosed = |held: &ConsentRecord| held.grants[0].disclosed.clone();
    // Approved for the address alone; the snapshot gains the confirmation.
    let alone = consent_with(None);
    assert_eq!(
        disclosed(&alone.within(&verified_email(true))),
        disclosed(&alone),
        "kept as approved, no confirmation added"
    );
    // The bare value approved while it was verified; the snapshot no longer
    // states the verification (it lapsed): the address the client was given
    // stays, stated as not verified now, never with the stale flag. Bug
    // prevented: a lapsed verification taking an approved, unchanged address
    // away from UserInfo and refresh.
    let bare_while_verified = consent_with(Some(true));
    let expired = {
        let mut kept = admitted(&reference, 1, true, &[]);
        kept.values = vec![AdmittedValue {
            schema_version: "v1".into(),
            name: "email".into(),
            value: Some(address.into()),
            verification: Some(AdmittedVerification {
                method: "email_code".into(),
                assurance_level: "basic".into(),
                verified_at: now - 7200,
                valid_until: Some(now - 60),
            }),
            evidence: Default::default(),
        }];
        claim_values(&reference, None, None, Some(&kept))
    };
    assert_eq!(
        disclosed(&bare_while_verified.within(&expired)),
        Some(DisclosedValue {
            value: address.into(),
            verified: Some(false),
        }),
        "a lapsed verification is stated as not standing"
    );
    // The verification gone from the snapshot altogether: the address stays,
    // with no verification stated, and none is invented.
    assert_eq!(
        disclosed(&bare_while_verified.within(&verified_email(false))),
        Some(DisclosedValue {
            value: address.into(),
            verified: None,
        })
    );
    assert_eq!(
        disclosed(&bare_while_verified.within(&verified_email(true))),
        disclosed(&bare_while_verified)
    );
    // A grant of the verified form loses its value once the verification no
    // longer stands.
    let mut verified_form = consent_with(Some(true));
    verified_form.grants[0].requires_verification = true;
    assert_eq!(
        disclosed(&verified_form.within(&verified_email(false))),
        None
    );
    assert_eq!(disclosed(&verified_form.within(&expired)), None);
    assert_eq!(
        disclosed(&verified_form.within(&verified_email(true))),
        disclosed(&verified_form)
    );
}

// A grant of an email's verification is held only while the snapshot still
// states that verification: a replacement holding only the bare address
// answers it with nothing, so the grant discloses nothing and no longer
// covers a request requiring it, while a known `false` still answers it.
// Bug prevented: an approved confirmation kept as an empty answer with no
// verification, counted as decided, offered as "false" in a new review.
#[test]
fn test_a_verification_grant_needs_a_stated_verification() {
    use super::super::admitted_disclosure::{AdmittedValue, AdmittedVerification};
    let mut reference = super::super::Profile::new(None::<&str>);
    reference.profile_type = super::super::ProfileType::Federated;
    let address = "alice@sid.example.com";
    let now = jiff::Timestamp::now().as_second();
    let snapshot = |verification: Option<AdmittedVerification>| {
        let mut kept = admitted(&reference, 1, true, &[]);
        kept.values = vec![AdmittedValue {
            schema_version: "v1".into(),
            name: "email".into(),
            value: Some(address.into()),
            verification,
            evidence: Default::default(),
        }];
        claim_values(&reference, None, None, Some(&kept))
    };
    let standing = || AdmittedVerification {
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at: now - 60,
        valid_until: None,
    };
    let mut consent = ConsentRecord::new(reference.id, "x");
    consent.status = ConsentStatus::Active;
    let mut grant = ClaimGrant::new(
        consent.id,
        "email",
        ClaimType::Attestation,
        ConsentMode::Static,
    );
    grant.disclosed = Some(DisclosedValue {
        value: String::new(),
        verified: Some(true),
    });
    consent.grants.push(grant);
    let request = ClaimRequest::required("email", ClaimType::Attestation);

    let bare = consent.within(&snapshot(None));
    assert_eq!(bare.grants[0].disclosed, None, "no verification stated");
    assert!(!bare.covers(ResourceId::generate(), &[], &[&request]));
    assert_eq!(disclosed_for(&request, &snapshot(None)), None);

    let held = consent.within(&snapshot(Some(standing())));
    assert_eq!(held.grants[0].disclosed, consent.grants[0].disclosed);
    assert!(held.covers(ResourceId::generate(), &[], &[&request]));

    // A known `false` (a local, unverified primary email) still answers.
    let local = super::super::Profile::new(None::<&str>);
    let unverified = super::super::ProfileEmail {
        id: super::super::ProfileEmailId::new(),
        profile_id: local.id,
        email: address.into(),
        label: super::super::EmailLabel::default(),
        custom_label: None,
        is_primary: true,
        verified: false,
        verified_at: None,
        code_confirmed_at: None,
        created_at: jiff::Timestamp::now(),
        updated_at: jiff::Timestamp::now(),
    };
    assert_eq!(
        disclosed_for(
            &request,
            &claim_values(&local, Some(&unverified), None, None)
        ),
        Some(DisclosedValue {
            value: String::new(),
            verified: Some(false),
        })
    );
}

// A Federated reference states a verification only from its source's
// verified evidence, while it stands: a verified email answers a value
// request, a verification request and one requiring the verification; an
// email confirmed alone answers only the verification request, with no
// address; an expired confirmation answers the verification as not
// standing and no request requiring it. Bug prevented: a confirmation
// alone answered as an empty address, a bare value read as verified, or a
// confirmation used after its end.
#[test]
fn test_a_federated_reference_states_only_its_sources_verification() {
    use super::super::admitted_disclosure::{AdmittedValue, AdmittedVerification};
    let mut reference = super::super::Profile::new(None::<&str>);
    reference.profile_type = super::super::ProfileType::Federated;
    let now = jiff::Timestamp::now().as_second();
    let verification = |valid_until: Option<i64>| AdmittedVerification {
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at: now - 3600,
        valid_until,
    };
    let kept = |email: AdmittedValue| {
        let mut kept = admitted(&reference, 1, true, &[]);
        kept.values = vec![email];
        kept
    };
    let email = |value: Option<&str>, verification| AdmittedValue {
        schema_version: "v1".into(),
        name: "email".into(),
        value: value.map(str::to_owned),
        verification,
        evidence: Default::default(),
    };
    let data = ClaimRequest::optional("email", ClaimType::Data);
    let attestation = ClaimRequest::optional("email", ClaimType::Attestation);
    let verified_data = ClaimRequest::optional("email", ClaimType::Data).verified();
    let answers = |values: &ClaimValues| {
        [&data, &attestation, &verified_data].map(|request| disclosed_for(request, values))
    };
    let address = "alice@sid.example.com";
    let shown = |verified| {
        Some(DisclosedValue {
            value: address.into(),
            verified,
        })
    };
    let confirmation = |stands| {
        Some(DisclosedValue {
            value: String::new(),
            verified: Some(stands),
        })
    };

    let verified = claim_values(
        &reference,
        None,
        None,
        Some(&kept(email(Some(address), Some(verification(None))))),
    );
    assert_eq!(
        answers(&verified),
        [shown(Some(true)), confirmation(true), shown(Some(true))]
    );
    let bare = claim_values(
        &reference,
        None,
        None,
        Some(&kept(email(Some(address), None))),
    );
    // A bare address answers the value alone: nothing is known of its
    // verification, so a request for the verification has no answer (not
    // a refusal, not `false`).
    assert_eq!(answers(&bare), [shown(None), None, None]);
    let alone = claim_values(
        &reference,
        None,
        None,
        Some(&kept(email(None, Some(verification(None))))),
    );
    assert!(alone.values.is_empty());
    assert_eq!(answers(&alone), [None, confirmation(true), None]);
    let expired = claim_values(
        &reference,
        None,
        None,
        Some(&kept(email(
            Some(address),
            Some(verification(Some(now - 60))),
        ))),
    );
    assert_eq!(
        answers(&expired),
        [shown(Some(false)), confirmation(false), None]
    );
}

/// A Federated reference answers only from the disclosure its identity
/// proved: never from names held on the reference itself, never the
/// formatted `name`, and nothing before a disclosure is kept; its absence of
/// a claim is known only when the kept snapshot is whole. Bug prevented:
/// a local value mixed into what the outside identity disclosed, or the
/// OIDC `name` projection answered without a proven field.
#[test]
fn test_a_federated_reference_answers_only_from_its_kept_disclosure() {
    let mut reference = super::super::Profile::new(None::<&str>);
    reference.profile_type = super::super::ProfileType::Federated;
    reference.given_name = Some("Local".into());
    reference.family_name = Some("Name".into());

    let none = claim_values(&reference, None, None, None);
    assert!(none.values.is_empty() && !none.whole);

    let kept = admitted(
        &reference,
        1,
        false,
        &[("given_name", "Dmitry"), ("name", "Dmitry P")],
    );
    let part = claim_values(&reference, None, None, Some(&kept));
    assert_eq!(part.values, vec![("given_name", value("Dmitry"))]);
    assert!(!part.whole);
    let whole = claim_values(
        &reference,
        None,
        None,
        Some(&admitted(&reference, 1, true, &[("given_name", "Dmitry")])),
    );
    assert!(whole.whole);

    // A local Profile is unchanged: its own values, whole.
    let mut local = super::super::Profile::new(None::<&str>);
    local.given_name = Some("Alice".into());
    let own = claim_values(&local, None, None, Some(&kept));
    assert_eq!(
        own.values,
        vec![("name", value("Alice")), ("given_name", value("Alice"))]
    );
    assert!(own.whole);
}

/// `kept` as received whole for each use of `whole` with the request it
/// names (data claims without a verification requirement).
fn whole_for(
    mut kept: super::super::admitted_disclosure::AdmittedDisclosure,
    whole: &[([u8; 32], &[&str])],
) -> super::super::admitted_disclosure::AdmittedDisclosure {
    use super::super::admitted_disclosure::{KeptClaim, UseDecision};
    kept.decisions = whole
        .iter()
        .map(|(scope, names)| UseDecision {
            scope: *scope,
            whole_for: Some(
                names
                    .iter()
                    .map(|name| KeptClaim {
                        name: (*name).into(),
                        attestation: false,
                        requires_verification: false,
                    })
                    .collect(),
            ),
            answered: Vec::new(),
            declined: Vec::new(),
        })
        .collect();
    kept.decisions.sort_by_key(|a| a.scope);
    kept
}

/// A subscription of an admitted outside identity follows only a snapshot
/// whole for its own use: after a lost whole answer, a part of a newer
/// revision showing only the phone rewrites nothing, neither erasing the
/// subscribed name nor answering it from the older revision. The same
/// revision received whole by another use Y, or by this use X for a request
/// that did not name the name, still rewrites nothing of X's consent: what
/// X was answered with says nothing about the name. A whole snapshot of that
/// revision for X's own request delivers the new phone and the name's
/// removal together. Bug prevented: a partial disclosure, or another use's
/// whole one, read as the deletion of what X was not shown.
#[test]
fn test_a_partial_disclosure_rewrites_no_subscription() {
    let mut reference = super::super::Profile::new(None::<&str>);
    reference.profile_type = super::super::ProfileType::Federated;
    let (x, y) = ([0x0a; 32], [0x0b; 32]);
    let mut c = make_consent();
    share(
        &mut c,
        "given_name",
        ClaimType::Data,
        ConsentMode::Subscribed,
        "Dmitry",
    );
    share(
        &mut c,
        "phone_number",
        ClaimType::Data,
        ConsentMode::Subscribed,
        "+380501234567",
    );

    let part = admitted(&reference, 2, false, &[("phone_number", "+380507654321")]);
    assert_eq!(
        c.subscribed_delivery_from(&claim_values(&reference, None, None, Some(&part)), &[x]),
        None
    );

    // Revision 2 received whole by Y, and by X only for the phone: X's
    // consent keeps the name it holds, and its answer withholds it rather
    // than answering it from the older revision.
    let revision = admitted(&reference, 2, true, &[("phone_number", "+380507654321")]);
    for others in [
        whole_for(revision.clone(), &[(y, &["phone_number"])]),
        whole_for(
            revision.clone(),
            &[(x, &["phone_number"]), (y, &["given_name", "phone_number"])],
        ),
    ] {
        let values = claim_values(&reference, None, None, Some(&others));
        assert_eq!(c.subscribed_delivery_from(&values, &[x]), None);
        let given = |consent: &ConsentRecord| {
            consent
                .grants
                .iter()
                .find(|g| g.claim_name == "given_name")
                .unwrap()
                .disclosed
                .clone()
        };
        assert_eq!(given(&c), Some(value("Dmitry")), "X's consent is unchanged");
        assert_eq!(
            given(&c.within(&values)),
            None,
            "and its answer withholds it"
        );
    }

    let whole = whole_for(revision, &[(x, &["given_name", "phone_number"])]);
    let delivered = c
        .subscribed_delivery_from(&claim_values(&reference, None, None, Some(&whole)), &[x])
        .unwrap();
    assert_eq!(
        delivered,
        vec![
            DisclosureUpdate {
                claim_name: "given_name".into(),
                prior: Some(value("Dmitry")),
                next: None,
            },
            DisclosureUpdate {
                claim_name: "phone_number".into(),
                prior: Some(value("+380501234567")),
                next: Some(value("+380507654321")),
            },
        ]
    );

    // A part of the same revision showing every subscribed claim delivers.
    let part_with_all = admitted(
        &reference,
        3,
        false,
        &[("given_name", "Vasily"), ("phone_number", "+380501234567")],
    );
    let delivered = c
        .subscribed_delivery_from(
            &claim_values(&reference, None, None, Some(&part_with_all)),
            &[x],
        )
        .unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].next, Some(value("Vasily")));

    // A subscribed verification of the email: a part holding the address
    // without its verification answers that grant with nothing, so it
    // rewrites no subscription, the changed phone included; a whole
    // revision without the verification removes it. Bug prevented: a part
    // that lost the full answer read as the verification's removal, applied
    // together with another subscription's change.
    let mut v = make_consent();
    let mut attestation = ClaimGrant::new(
        v.id,
        "email",
        ClaimType::Attestation,
        ConsentMode::Subscribed,
    );
    attestation.disclosed = Some(DisclosedValue {
        value: String::new(),
        verified: Some(true),
    });
    v.grants.push(attestation);
    share(
        &mut v,
        "phone_number",
        ClaimType::Data,
        ConsentMode::Subscribed,
        "+380501234567",
    );
    let bare_part = admitted(
        &reference,
        4,
        false,
        &[
            ("email", "alice@sid.example.com"),
            ("phone_number", "+380507654321"),
        ],
    );
    assert_eq!(
        v.subscribed_delivery_from(
            &claim_values(&reference, None, None, Some(&bare_part)),
            &[x]
        ),
        None,
        "a part without the verification rewrites nothing"
    );
    let mut bare_whole = whole_for(
        admitted(
            &reference,
            4,
            true,
            &[
                ("email", "alice@sid.example.com"),
                ("phone_number", "+380507654321"),
            ],
        ),
        &[(x, &["email", "phone_number"])],
    );
    // X's request asked for the email's verification, not its value.
    bare_whole.decisions[0].whole_for.as_mut().unwrap()[0].attestation = true;
    let delivered = v
        .subscribed_delivery_from(
            &claim_values(&reference, None, None, Some(&bare_whole)),
            &[x],
        )
        .unwrap();
    assert!(
        delivered
            .iter()
            .any(|u| u.claim_name == "email" && u.next.is_none()),
        "a whole revision without it removes the verification: {delivered:?}"
    );
}

#[test]
fn test_consent_new_is_requested() {
    let c = make_consent_requested();
    assert_eq!(c.client_id, "site_abc_client_id");
    assert_eq!(c.status, ConsentStatus::Requested);
    assert!(c.grants.is_empty());
    assert!(c.scope_grants.is_empty());
    assert!(c.revoked_at.is_none());
}

#[test]
fn test_consent_grant_transitions_to_active() {
    let mut c = make_consent_requested();
    assert!(c.as_requested().is_some());
    assert!(c.as_active().is_none());

    c.as_requested().unwrap().grant();
    assert_eq!(c.status, ConsentStatus::Active);
    assert!(c.as_active().is_some());
    assert!(c.as_requested().is_none());
}

#[test]
fn test_consent_deny_transitions_to_revoked() {
    let mut c = make_consent_requested();
    c.as_requested().unwrap().deny();
    assert_eq!(c.status, ConsentStatus::Revoked);
    assert!(c.revoked_at.is_some());
    assert!(c.as_requested().is_none());
    assert!(c.as_active().is_none());
}

#[test]
fn test_grant_claim() {
    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    c.grant_claim(
        "passport_verified",
        ClaimType::Attestation,
        ConsentMode::Subscribed,
    );

    assert_eq!(c.grants.len(), 2);
    assert_eq!(c.grants[0].claim_name, "email");
    assert_eq!(c.grants[0].claim_type, ClaimType::Data);
    assert_eq!(c.grants[0].mode, ConsentMode::Static);
    assert_eq!(c.grants[1].claim_name, "passport_verified");
    assert_eq!(c.grants[1].claim_type, ClaimType::Attestation);
    assert_eq!(c.grants[1].mode, ConsentMode::Subscribed);
}

/// A later decision on an active claim changes only its update mode: the
/// claim keeps one grant and its grant time, so a snapshot grant becomes a
/// subscription (or back) without counting as a new grant.
#[test]
fn test_grant_claim_again_changes_only_the_mode() {
    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    let granted_at = c.grants[0].granted_at;

    c.grant_claim("email", ClaimType::Data, ConsentMode::Subscribed);
    assert_eq!(c.grants.len(), 1);
    assert_eq!(c.grants[0].mode, ConsentMode::Subscribed);
    assert_eq!(c.grants[0].granted_at, granted_at);
}

/// Granting a revoked claim again renews that one grant with the new mode.
#[test]
fn test_grant_revoked_claim_renews_it() {
    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Subscribed);
    c.as_active().unwrap().revoke_claim("email");

    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    assert_eq!(c.grants.len(), 1);
    assert!(c.grants[0].is_active());
    assert_eq!(c.grants[0].mode, ConsentMode::Static);
}

/// Scopes accumulate per resource without duplicates; another resource gets
/// its own grant, so one resource's scopes never authorize another.
#[test]
fn test_grant_scopes_accumulates_per_resource() {
    let mut c = make_consent();
    let api = ResourceId::generate();
    let other = ResourceId::generate();

    c.grant_scopes(api, &scopes(&["openid", "read"]));
    c.grant_scopes(api, &scopes(&["read", "write"]));
    c.grant_scopes(other, &scopes(&["read"]));

    assert_eq!(c.scope_grants.len(), 2);
    let api_grant = c
        .scope_grants
        .iter()
        .find(|g| g.resource_id == api)
        .unwrap();
    assert_eq!(api_grant.scopes, scopes(&["openid", "read", "write"]));
    assert!(c.covers(api, &scopes(&["write"]), &[]));
    assert!(!c.covers(other, &scopes(&["write"]), &[]));
}

/// The consent covers a request only when every requested scope for that
/// resource and every requested claim is granted.
#[test]
fn test_covers_requires_every_scope_and_claim() {
    let mut c = make_consent();
    let api = ResourceId::generate();
    c.grant_scopes(api, &scopes(&["openid", "read"]));
    share(
        &mut c,
        "email",
        ClaimType::Data,
        ConsentMode::Static,
        "a@sid.example.com",
    );
    let email = ClaimRequest::required("email", ClaimType::Data);
    let phone = ClaimRequest::required("phone", ClaimType::Data);

    assert!(c.covers(api, &scopes(&["openid"]), &[&email]));
    assert!(!c.covers(api, &scopes(&["openid", "write"]), &[&email]));
    assert!(!c.covers(api, &scopes(&["openid"]), &[&email, &phone]));
    assert!(!c.covers(ResourceId::generate(), &scopes(&["openid"]), &[]));
}

/// A grant covers a required claim only as it is requested now: a grant of
/// the attestation does not cover a request for the value, and a grant of
/// the current value alone does not cover a request that needs its later
/// changes.
#[test]
fn test_covers_requires_the_requested_type_and_sharing() {
    let mut c = make_consent();
    let api = ResourceId::generate();
    share(
        &mut c,
        "passport",
        ClaimType::Attestation,
        ConsentMode::Static,
        "",
    );
    share(
        &mut c,
        "email",
        ClaimType::Data,
        ConsentMode::Static,
        "a@sid.example.com",
    );

    let passport_value = ClaimRequest::required("passport", ClaimType::Data);
    let passport_check = ClaimRequest::required("passport", ClaimType::Attestation);
    assert!(!c.covers(api, &[], &[&passport_value]));
    assert!(c.covers(api, &[], &[&passport_check]));

    let email_subscribed = ClaimRequest {
        subscription: ClaimSubscription::Required,
        ..ClaimRequest::required("email", ClaimType::Data)
    };
    assert!(!c.covers(api, &[], &[&email_subscribed]));
    c.grant_claim("email", ClaimType::Data, ConsentMode::Subscribed);
    assert!(c.covers(api, &[], &[&email_subscribed]));
}

/// Granting an active claim again takes the type now approved, not only the
/// mode: a re-approval after the client changed a request to the value
/// records the value.
#[test]
fn test_grant_again_takes_the_approved_type() {
    let mut c = make_consent();
    c.grant_claim("passport", ClaimType::Attestation, ConsentMode::Static);
    c.grant_claim("passport", ClaimType::Data, ConsentMode::Static);
    assert_eq!(c.grants.len(), 1);
    assert_eq!(c.grants[0].claim_type, ClaimType::Data);
}

/// A revoked claim, or a consent that is not active, covers nothing: an old
/// grant cannot skip the screen after the user withdrew it.
#[test]
fn test_covers_nothing_after_revocation() {
    let mut c = make_consent();
    let api = ResourceId::generate();
    c.grant_scopes(api, &scopes(&["openid"]));
    share(
        &mut c,
        "email",
        ClaimType::Data,
        ConsentMode::Static,
        "a@sid.example.com",
    );

    c.as_active().unwrap().revoke_claim("email");
    let email = ClaimRequest::required("email", ClaimType::Data);
    assert!(!c.covers(api, &scopes(&["openid"]), &[&email]));
    assert!(c.covers(api, &scopes(&["openid"]), &[]));

    c.as_active().unwrap().revoke_all();
    assert!(!c.covers(api, &scopes(&["openid"]), &[]));
    assert!(!make_consent_requested().covers(api, &[], &[]));
}

#[test]
fn test_revoke_claim() {
    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    c.grant_claim("phone", ClaimType::Data, ConsentMode::Static);

    c.as_active().unwrap().revoke_claim("email");
    assert!(!c.grants[0].is_active());
    assert!(c.grants[1].is_active());
    assert_eq!(c.active_grants().len(), 1);
}

#[test]
fn test_revoke_all() {
    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    c.grant_claim("phone", ClaimType::Data, ConsentMode::Static);

    c.as_active().unwrap().revoke_all();
    assert_eq!(c.status(), ConsentStatus::Revoked);
    assert!(c.revoked_at.is_some());
    assert!(!c.has_active_grants());
}

/// A value requested with its verification is answered only by a value its
/// source verified: an unverified one is no value for that request, so a
/// required one cannot be approved, and a grant of an unverified value does
/// not cover it on a later authorization. Bug prevented: an ordinary client
/// that requires a verified email receiving an unverified one.
#[test]
fn test_a_verified_request_is_answered_only_by_a_verified_value() {
    let value = |verified| DisclosedValue {
        value: "alice@sid.example.com".into(),
        verified,
    };
    let verified = ClaimRequest::required("email", ClaimType::Data).verified();
    for unverified in [None, Some(false)] {
        assert_eq!(
            disclosed_for(&verified, &held(vec![("email", value(unverified))])),
            None
        );
    }
    assert_eq!(
        disclosed_for(&verified, &held(vec![("email", value(Some(true)))])),
        Some(value(Some(true)))
    );
    // A bare request still takes the value as it is.
    let bare = ClaimRequest::required("email", ClaimType::Data);
    assert_eq!(
        disclosed_for(&bare, &held(vec![("email", value(Some(false)))])),
        Some(value(Some(false)))
    );

    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    let grant = c
        .grants
        .iter_mut()
        .find(|g| g.claim_name == "email")
        .unwrap();
    grant.disclosed = Some(value(Some(false)));
    assert!(!c.covers_claims(&[&verified]));
    assert!(c.covers_claims(&[&bare]));
    c.grants[0].disclosed = Some(value(Some(true)));
    assert!(c.covers_claims(&[&verified]));
}

#[test]
fn test_gateway_returns_none_after_revoke() {
    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    c.as_active().unwrap().revoke_all();
    assert!(c.as_active().is_none());
}

#[test]
fn test_active_grants() {
    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);
    c.grant_claim("phone", ClaimType::Data, ConsentMode::Static);
    c.grant_claim("name", ClaimType::Data, ConsentMode::Static);

    c.as_active().unwrap().revoke_claim("phone");
    let active = c.active_grants();
    assert_eq!(active.len(), 2);
    assert!(active.iter().all(|g| g.claim_name != "phone"));
}

#[test]
fn test_claim_request_required() {
    let r = ClaimRequest::required("email", ClaimType::Data);
    assert_eq!(r.level, ClaimLevel::Required);
    assert!(r.justification.is_none());
}

#[test]
fn test_claim_request_demanded() {
    let r = ClaimRequest::demanded(
        "age_verified",
        ClaimType::Attestation,
        "Age-restricted content by law.",
    );
    assert_eq!(r.level, ClaimLevel::Demanded);
    assert_eq!(
        r.justification.as_deref(),
        Some("Age-restricted content by law.")
    );
}

#[test]
fn test_claim_request_optional() {
    let r = ClaimRequest::optional("phone", ClaimType::Data);
    assert_eq!(r.level, ClaimLevel::Optional);
}

/// The consent screen's rules (authz/consent-flow.md, consent screen UX): a
/// required subscription admits only updates, a subscription of none admits
/// no updates, and a required claim cannot be left unshared in an approval.
#[test]
fn test_claim_request_admits_only_the_offered_choices() {
    let mut r = ClaimRequest::required("email", ClaimType::Data);
    r.subscription = ClaimSubscription::Required;
    assert!(!r.admits(ClaimSharing::None));
    assert!(!r.admits(ClaimSharing::Static));
    assert!(r.admits(ClaimSharing::Subscribed));

    let mut r = ClaimRequest::optional("phone", ClaimType::Data);
    r.subscription = ClaimSubscription::Preferred;
    assert!(r.admits(ClaimSharing::None));
    assert!(r.admits(ClaimSharing::Static));
    assert!(r.admits(ClaimSharing::Subscribed));

    let r = ClaimRequest::demanded("family", ClaimType::Data, "portions");
    assert!(r.admits(ClaimSharing::None));
    assert!(r.admits(ClaimSharing::Static));
    assert!(!r.admits(ClaimSharing::Subscribed));
}

#[test]
fn test_claim_level_serde() {
    let l = ClaimLevel::Demanded;
    let json = serde_json::to_string(&l).unwrap();
    assert_eq!(json, "\"demanded\"");
    let parsed: ClaimLevel = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, ClaimLevel::Demanded);
}

#[test]
fn test_claim_type_serde() {
    let t = ClaimType::Attestation;
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"attestation\"");
    let parsed: ClaimType = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, ClaimType::Attestation);
}

#[test]
fn test_consent_status_serde() {
    let s = ConsentStatus::Revoked;
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(json, "\"revoked\"");
    let parsed: ConsentStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, ConsentStatus::Revoked);

    let s2 = ConsentStatus::Requested;
    let json2 = serde_json::to_string(&s2).unwrap();
    assert_eq!(json2, "\"requested\"");
    let parsed2: ConsentStatus = serde_json::from_str(&json2).unwrap();
    assert_eq!(parsed2, ConsentStatus::Requested);
}

/// The stored text of every status, claim type and consent mode reads back
/// as itself, and an unknown value is an error rather than a default a
/// stored row never had.
#[test]
fn test_stored_names_parse_back() {
    for s in [
        ConsentStatus::Requested,
        ConsentStatus::Active,
        ConsentStatus::Revoked,
        ConsentStatus::Expired,
    ] {
        assert_eq!(s.as_str().parse::<ConsentStatus>(), Ok(s));
    }
    for t in [ClaimType::Data, ClaimType::Attestation] {
        assert_eq!(t.as_str().parse::<ClaimType>(), Ok(t));
    }
    for m in [ConsentMode::Static, ConsentMode::Subscribed] {
        assert_eq!(m.as_str().parse::<ConsentMode>().ok(), Some(m));
    }
    for l in [
        ClaimLevel::Required,
        ClaimLevel::Demanded,
        ClaimLevel::Optional,
    ] {
        assert_eq!(l.as_str().parse::<ClaimLevel>().ok(), Some(l));
    }
    for s in [
        ClaimSubscription::Required,
        ClaimSubscription::Preferred,
        ClaimSubscription::None,
    ] {
        assert_eq!(s.as_str().parse::<ClaimSubscription>().ok(), Some(s));
    }
    assert!("granted".parse::<ConsentStatus>().is_err());
    assert!("".parse::<ClaimType>().is_err());
    assert!("none".parse::<ConsentMode>().is_err());
}

#[test]
fn test_consent_serde_roundtrip() {
    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Subscribed);
    c.grant_scopes(ResourceId::generate(), &scopes(&["openid"]));

    let json = serde_json::to_string(&c).unwrap();
    let parsed: ConsentRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, c);
}

#[test]
fn test_consent_id_unique() {
    let id1 = ConsentId::new();
    let id2 = ConsentId::new();
    assert_ne!(id1, id2);
}

#[test]
fn test_double_claim_revoke_is_idempotent() {
    let mut c = make_consent();
    c.grant_claim("email", ClaimType::Data, ConsentMode::Static);

    c.as_active().unwrap().revoke_claim("email");
    let first_revoke = c.grants[0].revoked_at;
    // Second revoke_claim through gateway — claim already revoked, no change.
    c.as_active().unwrap().revoke_claim("email");
    assert_eq!(c.grants[0].revoked_at, first_revoke);
}
