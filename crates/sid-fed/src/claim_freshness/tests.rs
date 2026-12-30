// SPDX-License-Identifier: AGPL-3.0-only
//! A recipient asking whether what it holds still stands: who asks, which
//! copy it means, what the source may say of it, and to which copy the
//! answer applies.

use std::sync::Arc;
use std::time::Duration;

use sid_core::models::{OfflineLimits, StatusPolicy, StatusRequirement};
use sid_storage::sqlite::SqliteBackend;

use super::*;
use crate::allocation::ContextAllocation;
use crate::disclosure_request::{ClaimKind, ClaimLevel, ClaimSubscription};
use crate::field_attestation::FieldAttestation;
use crate::held_disclosure::ClaimTerms;
use crate::recipient::{ClassicalVerdict, Recipient, RecipientError};
use crate::site_key::SiteKey;
use crate::test_support::{
    ISOLATED_FIELD_PURPOSE, OTHER_SITE_KEY, SITE_KEY, Tree, attested, disclosed, enroll,
    freshness_result, hold_platform, organization_ca, organization_status, site_key,
    site_public_key, source_authority,
};

const MOUNT: &str = "https://b.sid.example.com";
const SALT: [u8; 32] = [0x5a; 32];

const RELAXED: StatusPolicy = StatusPolicy {
    issuer: StatusRequirement::Offline(OfflineLimits::ANY),
    authorities: StatusRequirement::Offline(OfflineLimits::ANY),
};

fn source() -> Uuid {
    crate::test_support::ORGANIZATIONS[0]
}

fn other_source() -> Uuid {
    crate::test_support::ORGANIZATIONS[1]
}

fn organization() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0b0b)
}

fn site() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c)
}

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn claim(name: &str, kind: ClaimKind, requires_verification: bool) -> RequestedClaim {
    RequestedClaim {
        name: name.into(),
        kind,
        level: ClaimLevel::Optional,
        subscription: ClaimSubscription::None,
        justification: None,
        requires_verification,
    }
}

/// How an email is held: its value, its confirmation, or both.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    Value,
    Confirmation,
    Verified,
}

impl Form {
    fn claim(self) -> RequestedClaim {
        match self {
            Self::Value => claim("email", ClaimKind::Data, false),
            Self::Confirmation => claim("email", ClaimKind::Attestation, false),
            Self::Verified => claim("email", ClaimKind::Data, true),
        }
    }
}

/// The source's current fields: each name with the commitment it has now,
/// and the email commitment its standing confirmation is about.
#[derive(Clone)]
struct Current {
    leaves: Vec<(&'static str, [u8; 32])>,
    confirmed: Option<[u8; 32]>,
}

fn leaf(name: &str, value: &str) -> [u8; 32] {
    sid_crypto::profile_tree::field_leaf("v1", name, &SALT, value.as_bytes())
}

impl Current {
    fn first() -> Self {
        let email = leaf("email", "alice@sid.example.com");
        Self {
            leaves: vec![
                ("email", email),
                ("given_name", leaf("given_name", "Alice")),
            ],
            confirmed: Some(email),
        }
    }

    /// The source's own decision on one disclosed fact.
    fn holds(&self, name: &str, fact: DisclosedFact<'_>) -> bool {
        match fact {
            DisclosedFact::Value(field) => self
                .leaves
                .iter()
                .any(|(current, leaf)| *current == name && *leaf == field.commitment),
            DisclosedFact::Confirmation(evidence) => {
                self.confirmed == Some(evidence.attestation.commitment)
            }
        }
    }
}

/// B's copy of a Work answer: the email in `form`, the given name when
/// `named`, and a refused phone number.
fn copy(form: Form, named: bool) -> (HeldAnswer, Vec<RequestedClaim>) {
    copy_until(form, named, None)
}

/// [`copy`] whose confirmation ends at `valid_until`.
fn copy_until(
    form: Form,
    named: bool,
    valid_until: Option<i64>,
) -> (HeldAnswer, Vec<RequestedClaim>) {
    let email = leaf("email", "alice@sid.example.com");
    let given = leaf("given_name", "Alice");
    let tree = Tree::new(&[email, given]);
    let statement = FieldAttestation {
        source: FieldSource::Organization(source()),
        name: "email".into(),
        schema_version: "v1".into(),
        commitment: email,
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at: now() - 60,
        valid_until,
    };
    let mut claims = vec![form.claim()];
    let mut fields = Map::new();
    let mut attestations = Map::new();
    let mut confirmations = Map::new();
    if form != Form::Confirmation {
        fields.insert(
            "email".into(),
            disclosed(&tree, "v1", "alice@sid.example.com", &SALT, 0, &email),
        );
    }
    match form {
        Form::Value => {}
        Form::Verified => {
            attestations.insert("email".into(), attested(&statement, None));
        }
        Form::Confirmation => {
            confirmations.insert("email".into(), attested(&statement, Some((&tree, 0))));
        }
    }
    if named {
        claims.push(claim("given_name", ClaimKind::Data, false));
        fields.insert(
            "given_name".into(),
            disclosed(&tree, "v1", "Alice", &SALT, 1, &given),
        );
    }
    let phone = claim("phone_number", ClaimKind::Data, false);
    let terms = |claim: &RequestedClaim| ClaimTerms {
        name: claim.name.clone(),
        attestation: claim.kind == ClaimKind::Attestation,
        requires_verification: claim.requires_verification,
    };
    claims.push(phone.clone());
    let held = HeldAnswer {
        source: Some(source_authority(source())),
        binding: Uuid::from_u128(7),
        revision: 3,
        complete: true,
        root: tree.root(),
        answered: claims.iter().map(terms).collect(),
        declined: vec![terms(&phone)],
        disclosed_fields: fields,
        attestations,
        confirmations,
    };
    (held, claims)
}

/// B's question with `nonce` about its copy `held`.
fn question(held: &HeldAnswer, claims: &[RequestedClaim], nonce: &str) -> FreshnessRequest {
    FreshnessRequest {
        organization: organization(),
        site: site(),
        issuer: "https://sid.example.com/i/a".into(),
        client_id: "b-site".into(),
        binding: held.binding,
        source: None,
        nonce: nonce.into(),
        not_after: now() + 60,
        claims: claims.to_vec(),
        held_disclosure: [0; 32],
        certificate: enroll(organization(), site(), &site_public_key(SITE_KEY), &[MOUNT]),
        chain: vec![],
    }
    .about(held, organization())
    .expect("a readable copy")
}

fn signed(request: &FreshnessRequest, seed: u8) -> Vec<u8> {
    let key = SiteKey::read(&site_key(seed)).unwrap();
    sealed_request(&request.payload(), |input| {
        Ok::<_, std::convert::Infallible>(key.sign(input))
    })
    .unwrap()
}

fn pending(request: &FreshnessRequest) -> PendingCheck {
    PendingCheck {
        request: request.clone(),
        digest: request_digest(&signed(request, SITE_KEY)),
        recipient: organization(),
    }
}

/// What the source answers `request` from the answer it approved, which is
/// `approved`, and its `current` fields.
fn answer(request: &FreshnessRequest, approved: &HeldAnswer, current: &Current) -> CopyFreshness {
    let prepared = approved.prepare_on(&request.claims).unwrap();
    let answers = prepared.answers(&request.claims);
    let stated = ApprovedAnswer {
        source: approved.source.map(|source| source.organization),
        binding: approved.binding,
        revision: approved.revision,
        complete: prepared.answer().complete,
        root: approved.root,
        answers: &answers,
    };
    if !request.names(&stated, organization()) {
        return CopyFreshness::NotTheApprovedCopy;
    }
    let Ok(facts) = assess(
        &request.claims,
        &answers,
        SystemTime::now(),
        |name, fact| Ok::<_, std::convert::Infallible>(current.holds(name, fact)),
    );
    CopyFreshness::Facts(facts)
}

fn result(check: &PendingCheck, copy: CopyFreshness) -> FreshnessResult {
    FreshnessResult {
        source: FieldSource::Organization(source()),
        request: check.digest,
        checked_at: now(),
        copy,
    }
}

fn fact(name: &str, value: Option<bool>, confirmation: Option<bool>) -> FactFreshness {
    FactFreshness {
        name: name.into(),
        value,
        confirmation,
    }
}

async fn recipient() -> Recipient {
    let store = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
    let recipient =
        Recipient::new(store, ClassicalVerdict).with_isolated_field_purpose(ISOLATED_FIELD_PURPOSE);
    hold_platform(&recipient, 1, &[]).await;
    for organization in [source(), other_source()] {
        recipient
            .record_issuer_status(
                ContextAllocation::Development,
                organization,
                &organization_ca(organization),
                &[],
                &organization_status(organization, 1, &[]),
                SystemTime::now(),
            )
            .await
            .unwrap();
    }
    recipient
}

// The question verifies as its own site's and reads back as signed. Another
// site's key, another organization than the certificate's, a passed end and
// one too far are refused, and so is an entry's disclosure request in its
// place. Bug prevented: status given to whoever knows a BindingId, or one
// kind of site statement answered as another.
#[tokio::test]
async fn only_the_enrolled_site_asks() {
    let recipient = recipient().await;
    let (held, claims) = copy(Form::Value, true);
    let request = question(&held, &claims, "n-1");
    let at = SystemTime::now();
    let jws = signed(&request, SITE_KEY);
    let verified = recipient
        .accept_freshness_request(&jws, &RELAXED, at)
        .await
        .unwrap();
    assert_eq!(verified.request, request);
    assert_eq!(verified.participant.site.into_uuid(), site());
    assert_eq!(verified.digest, request_digest(&jws));

    let refused = |jws: Vec<u8>, at: SystemTime| {
        let recipient = &recipient;
        async move {
            match recipient.accept_freshness_request(&jws, &RELAXED, at).await {
                Err(RecipientError::ClaimFreshness(e)) => e,
                other => panic!("expected a refused question, got {other:?}"),
            }
        }
    };
    assert!(matches!(
        refused(signed(&request, OTHER_SITE_KEY), at).await,
        FreshnessError::Envelope(_)
    ));
    let other = FreshnessRequest {
        organization: source(),
        ..request.clone()
    };
    assert_eq!(
        refused(signed(&other, SITE_KEY), at).await,
        FreshnessError::Scope("organization")
    );
    assert_eq!(
        refused(jws, at + Duration::from_secs(120)).await,
        FreshnessError::Time
    );
    let distant = FreshnessRequest {
        not_after: now() + MAX_WINDOW_SECS + 60,
        ..request.clone()
    };
    assert_eq!(
        refused(signed(&distant, SITE_KEY), at).await,
        FreshnessError::Time
    );
    let key = SiteKey::read(&site_key(SITE_KEY)).unwrap();
    let entry = crate::disclosure_request::sealed(&request.payload(), |input| {
        Ok::<_, std::convert::Infallible>(key.sign(input))
    })
    .unwrap();
    assert!(matches!(
        refused(entry, at).await,
        FreshnessError::Envelope(_)
    ));
}

// The issuer asked answers only the client registered with it now for exactly
// the site that signed. Each case differs from the permitted one in a single
// fact: the question's issuer, the issuer's organization, the client's
// identifier, activity, organization and admission, and the site or
// organization that admission states. Bug prevented: a site's lasting key
// standing for a client withdrawn or registered for another site.
#[tokio::test]
async fn only_the_signing_sites_registered_client_asks() {
    use sid_core::models::OrgId;
    use sid_core::models::oidc_issuer::{IssuerAuthority, IssuerHandle, IssuerId};
    let (held, claims) = copy(Form::Value, true);
    let request = question(&held, &claims, "n-1");
    let verified = recipient()
        .await
        .accept_freshness_request(&signed(&request, SITE_KEY), &RELAXED, SystemTime::now())
        .await
        .unwrap();
    let org = |id: Uuid| OrgId::from_uuid(id).unwrap();
    let issuer = OidcIssuer {
        id: IssuerId::generate(),
        handle: IssuerHandle::generate(),
        canonical_url: request.issuer.clone(),
        authority: IssuerAuthority::Local,
        recipient_org: org(organization()),
        created_at: jiff::Timestamp::now(),
    };
    let admitted = |recipient_org: Uuid, site: Uuid| {
        let admission = Admission {
            recipient_org,
            site,
            mount: crate::participant::Mount::parse(MOUNT).unwrap(),
            revision: 1,
            allow_personal_profiles: true,
            allow_foreign_corporate_profiles: false,
            admitted_sources: vec![],
            not_before: now() - 60,
            not_after: now() + 60,
            certificate: request.certificate.clone(),
            chain: vec![],
        };
        let key = SiteKey::read(&site_key(SITE_KEY)).unwrap();
        crate::admission::sealed(&admission.payload(), |input| {
            Ok::<_, std::convert::Infallible>(key.sign(input))
        })
        .ok()
    };
    let client = OAuth2Client {
        client_id: request.client_id.clone(),
        org_id: Some(org(organization())),
        participant_admission: admitted(organization(), site()),
        ..sid_plugin::conformance::client_registry::client()
    };
    verified.check_client(&issuer, &client).unwrap();

    let another_issuer = OidcIssuer {
        canonical_url: "https://sid.example.com/i/b".into(),
        ..issuer.clone()
    };
    let another_organizations = OidcIssuer {
        recipient_org: org(source()),
        ..issuer.clone()
    };
    let changed = |change: &dyn Fn(&mut OAuth2Client)| {
        let mut client = client.clone();
        change(&mut client);
        client
    };
    for (what, issuer, client) in [
        ("another issuer", &another_issuer, client.clone()),
        (
            "an issuer of another organization",
            &another_organizations,
            changed(&|c| c.org_id = Some(org(source()))),
        ),
        (
            "another client",
            &issuer,
            changed(&|c| c.client_id = "other".into()),
        ),
        ("withdrawn", &issuer, changed(&|c| c.active = false)),
        (
            "a client of another organization",
            &issuer,
            changed(&|c| c.org_id = Some(org(source()))),
        ),
        (
            "no site's client",
            &issuer,
            changed(&|c| c.participant_admission = None),
        ),
        (
            "another site's client",
            &issuer,
            changed(&|c| c.participant_admission = admitted(organization(), source())),
        ),
        (
            "a site of another organization",
            &issuer,
            changed(&|c| c.participant_admission = admitted(source(), site())),
        ),
    ] {
        let answer = verified.check_client(issuer, &client);
        assert!(
            matches!(answer, Err(FreshnessRefused::NotPermitted)),
            "{what}: {answer:?}"
        );
    }
}

// For each form of an email the source says exactly what the copy holds: a
// value, a confirmation, or both, each on its own. A lost confirmation
// leaves the value current; a changed or removed value is stale. The
// refused phone number is never mentioned, not even once the source has
// one. Bug prevented: an answer that merges the two facts, or that tells a
// site a field it was refused now exists.
#[test]
fn each_disclosed_fact_is_answered_apart() {
    let unchanged = Current::first();
    let filled = Current {
        leaves: [
            unchanged.leaves.clone(),
            vec![("phone_number", leaf("phone_number", "+380441234567"))],
        ]
        .concat(),
        ..unchanged.clone()
    };
    let unconfirmed = Current {
        confirmed: None,
        ..unchanged.clone()
    };
    let new = leaf("email", "alice.new@sid.example.com");
    let changed = Current {
        leaves: vec![("email", new), unchanged.leaves[1]],
        confirmed: Some(new),
    };
    let removed = Current {
        leaves: vec![unchanged.leaves[1]],
        confirmed: None,
    };
    for form in [Form::Value, Form::Confirmation, Form::Verified] {
        let (held, claims) = copy(form, false);
        let request = question(&held, &claims, "n-1");
        for (current, value, confirmation) in [
            (&unchanged, true, true),
            (&filled, true, true),
            (&unconfirmed, true, false),
            (&changed, false, false),
            (&removed, false, false),
        ] {
            let expected = fact(
                "email",
                (form != Form::Confirmation).then_some(value),
                (form != Form::Value).then_some(confirmation),
            );
            let told = answer(&request, &held, current);
            assert_eq!(told, CopyFreshness::Facts(vec![expected]));
            let check = pending(&request);
            let given = result(&check, told);
            assert_eq!(check.apply(given.clone(), &held), Ok(given));
        }
    }
}

// A changed given name is stale only for the recipient that holds it: the
// other recipient's answer does not change. Bug prevented: a private edit
// observable through a site that never received the field.
#[test]
fn a_change_is_told_only_to_whom_the_field_was_given() {
    let mut renamed = Current::first();
    renamed.leaves[1].1 = leaf("given_name", "Alicia");
    let (b, b_claims) = copy(Form::Value, true);
    let (c, c_claims) = copy(Form::Value, false);
    assert_eq!(
        answer(&question(&b, &b_claims, "n-b"), &b, &renamed),
        CopyFreshness::Facts(vec![
            fact("email", Some(true), None),
            fact("given_name", Some(false), None),
        ])
    );
    let asked = question(&c, &c_claims, "n-c");
    assert_eq!(
        answer(&asked, &c, &renamed),
        answer(&asked, &c, &Current::first())
    );
}

// A copy that is not the approved answer is told only that; it is named
// anew by every question, and never by an entry's condition. Bug prevented:
// a mismatch read as a change, or a digest that follows a copy around.
#[test]
fn another_copy_is_told_nothing_of_the_fields() {
    let (held, claims) = copy(Form::Value, true);
    let request = question(&held, &claims, "n-1");
    let mut replaced = held.clone();
    replaced.revision += 1;
    assert_eq!(
        answer(&request, &replaced, &Current::first()),
        CopyFreshness::NotTheApprovedCopy
    );
    assert_ne!(
        request.held_disclosure,
        question(&held, &claims, "n-2").held_disclosure
    );
    let mut entry = request.context();
    entry.redirect_uri = "https://b.sid.example.com/auth/federation/callback".into();
    assert_ne!(
        held.prepare_on(&claims)
            .unwrap()
            .condition_in(&entry, organization()),
        Some(request.held_disclosure)
    );
    let another = FreshnessRequest {
        binding: Uuid::from_u128(8),
        ..request
    };
    assert_eq!(another.about(&held, organization()), None);
}

// Evidence the source cannot read leaves the answer unknown as a whole. Bug
// prevented: an unavailable store reported as "nothing changed".
#[test]
fn unavailable_evidence_answers_nothing() {
    let (held, claims) = copy(Form::Verified, true);
    let prepared = held.prepare_on(&claims).unwrap();
    assert_eq!(
        assess(
            &claims,
            &prepared.answers(&claims),
            SystemTime::now(),
            |name, _| {
                if name == "email" {
                    Ok(true)
                } else {
                    Err("unavailable")
                }
            }
        ),
        Err("unavailable")
    );
}

// A confirmation that ends stops standing at its end though the source
// still holds the same value confirmed; the value beside it stays current.
// Bug prevented: an expired statement reported as standing because the
// source confirmed that address again.
#[test]
fn a_confirmation_stands_no_longer_than_its_statement() {
    let ends = now() + 60;
    for form in [Form::Confirmation, Form::Verified] {
        let (held, claims) = copy_until(form, false, Some(ends));
        let prepared = held.prepare_on(&claims).unwrap();
        let told = |at: i64| {
            let at = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(at).unwrap());
            let Ok(facts) = assess(&claims, &prepared.answers(&claims), at, |name, fact| {
                Ok::<_, std::convert::Infallible>(Current::first().holds(name, fact))
            });
            facts
        };
        let value = (form == Form::Verified).then_some(true);
        assert_eq!(told(ends - 1), [fact("email", value, Some(true))]);
        assert_eq!(told(ends), [fact("email", value, Some(false))]);
    }
}

// An answer applies only to the question and copy it was given for: a late
// one after the copy was replaced, one to another question, another
// source's, one checked outside the question's time and one naming other
// facts are refused. Bug prevented: a delayed "stale" marking the fields
// just renewed, or a "current" from before them.
#[test]
fn an_answer_applies_only_to_the_copy_asked_about() {
    let (held, claims) = copy(Form::Value, true);
    let request = question(&held, &claims, "n-1");
    let check = pending(&request);
    let told = answer(&request, &held, &Current::first());
    let given = result(&check, told.clone());
    // A lost reply is asked for again against the same copy.
    let again = pending(&question(&held, &claims, "n-2"));
    // One checked earlier in the question's time keeps that time.
    let earlier = FreshnessResult {
        checked_at: now() - 60,
        ..result(&again, told)
    };
    assert_eq!(again.apply(earlier.clone(), &held), Ok(earlier));

    let mut replaced = held.clone();
    replaced.revision += 1;
    assert_eq!(
        check.apply(given.clone(), &replaced),
        Err(FreshnessError::CopyReplaced)
    );
    assert_eq!(
        again.apply(given.clone(), &held),
        Err(FreshnessError::OtherQuestion("request"))
    );
    let foreign = FreshnessResult {
        source: FieldSource::Organization(other_source()),
        ..given.clone()
    };
    assert_eq!(
        check.apply(foreign, &held),
        Err(FreshnessError::OtherQuestion("source"))
    );
    for checked_at in [
        request.not_after + 1,
        request.not_after - MAX_WINDOW_SECS - 1,
    ] {
        let untimely = FreshnessResult {
            checked_at,
            ..given.clone()
        };
        assert_eq!(check.apply(untimely, &held), Err(FreshnessError::Time));
    }
    let more = FreshnessResult {
        copy: CopyFreshness::Facts(vec![
            fact("email", Some(true), None),
            fact("given_name", Some(true), None),
            fact("phone_number", Some(false), None),
        ]),
        ..given
    };
    assert_eq!(
        check.apply(more, &held),
        Err(FreshnessError::OtherQuestion("set of facts"))
    );
}

// A relayed answer is the source's own only under that source's signer:
// another organization's signer, a changed answer and a field attestation
// in its place are refused. Bug prevented: a relay, or another tenant,
// answering for the organization whose fields were checked.
#[tokio::test]
async fn a_relayed_answer_is_its_sources_own() {
    let recipient = recipient().await;
    let (held, claims) = copy(Form::Verified, true);
    let request = question(&held, &claims, "n-1");
    let check = pending(&request);
    let given = result(&check, answer(&request, &held, &Current::first()));
    let at = SystemTime::now();
    let own = FieldSource::Organization(source());
    let (jws, signer, chain) = freshness_result(&given, own);
    let accepted = recipient
        .accept_freshness_result(&jws, (&signer, &chain), None, &RELAXED, at)
        .await
        .unwrap();
    assert_eq!(accepted, given);

    for signer in [
        FieldSource::Organization(other_source()),
        FieldSource::Platform,
    ] {
        let (jws, signer, chain) = freshness_result(&given, signer);
        assert!(matches!(
            recipient
                .accept_freshness_result(&jws, (&signer, &chain), None, &RELAXED, at)
                .await,
            Err(RecipientError::Path(_))
        ));
    }

    let mut document: Value = serde_json::from_slice(&jws).unwrap();
    let changed = FreshnessResult {
        copy: CopyFreshness::NotTheApprovedCopy,
        ..given
    };
    document["payload"] = json!(URL_SAFE_NO_PAD.encode(changed.payload()));
    assert!(matches!(
        recipient
            .accept_freshness_result(
                document.to_string().as_bytes(),
                (&signer, &chain),
                None,
                &RELAXED,
                at
            )
            .await,
        Err(RecipientError::ClaimFreshness(FreshnessError::Envelope(_)))
    ));
    let attestation = &held.attestations["email"]["statement"];
    assert!(matches!(
        recipient
            .accept_freshness_result(
                attestation.to_string().as_bytes(),
                (&signer, &chain),
                None,
                &RELAXED,
                at
            )
            .await,
        Err(RecipientError::ClaimFreshness(FreshnessError::Envelope(_)))
    ));
}

// The question names the installation its copy came from: the organization
// with the authority certificate the site verified, or the platform. A copy
// whose authority was succeeded is still the same copy. Bug prevented: a
// relay left to pick one of an organization's installations, or a renewed
// authority making the same answer look like another one.
#[test]
fn a_question_names_the_authority_its_copy_was_issued_under() {
    let (held, claims) = copy(Form::Value, true);
    let request = question(&held, &claims, "n-1");
    assert_eq!(request.source, Some(source_authority(source())));
    let successor = HeldAnswer {
        source: Some(SourceAuthority {
            organization: source(),
            certificate: [9; 32],
        }),
        ..held.clone()
    };
    let renewed = question(&successor, &claims, "n-1");
    assert_ne!(renewed.source, request.source);
    assert_eq!(renewed.held_disclosure, request.held_disclosure);

    let personal = HeldAnswer {
        source: None,
        ..held
    };
    let platform = question(&personal, &claims, "n-1");
    assert_eq!(platform.source, None);
    let written: Value = serde_json::from_slice(&platform.payload()).unwrap();
    assert_eq!(written["source"], json!("platform"));
    assert_eq!(
        FreshnessRequest::read(&platform.payload()),
        Ok(platform.clone())
    );

    let mut document: Map<String, Value> = serde_json::from_slice(&request.payload()).unwrap();
    for unnamed in [
        json!(null),
        json!(source().to_string()),
        json!({ "organization": source().to_string() }),
        json!({ "authority": "AA", "organization": source().to_string() }),
    ] {
        document.insert("source".into(), unnamed);
        assert!(FreshnessRequest::read(&serde_json::to_vec(&document).unwrap()).is_err());
    }
}

// Each statement has one spelling and exactly its members. Bug prevented:
// two readers seeing different statements in the same signed bytes.
#[test]
fn a_statement_has_one_spelling() {
    let (held, claims) = copy(Form::Verified, true);
    let request = question(&held, &claims, "n-1");
    let check = pending(&request);
    let given = result(&check, answer(&request, &held, &Current::first()));
    assert_eq!(
        FreshnessRequest::read(&request.payload()),
        Ok(request.clone())
    );
    assert_eq!(FreshnessResult::read(&given.payload()), Ok(given.clone()));
    for payload in [request.payload(), given.payload()] {
        let mut spaced = payload.clone();
        spaced.push(b' ');
        assert!(FreshnessRequest::read(&spaced).is_err());
        assert!(FreshnessResult::read(&spaced).is_err());
        let mut more: Map<String, Value> = serde_json::from_slice(&payload).unwrap();
        more.insert("zone".into(), json!("a"));
        let more = serde_json::to_vec(&more).unwrap();
        assert!(FreshnessRequest::read(&more).is_err());
        assert!(FreshnessResult::read(&more).is_err());
    }
    // A fact of neither kind says nothing and is no answer.
    let mut empty = given;
    empty.copy = CopyFreshness::Facts(vec![fact("email", None, None)]);
    assert!(FreshnessResult::read(&empty.payload()).is_err());
}
