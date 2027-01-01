// SPDX-License-Identifier: AGPL-3.0-only
//! A recipient answered by reference to the evidence it holds
//! (pairwise-binding, conditional delivery): the held answer of an earlier
//! verified presentation, named by the condition of a new signed request,
//! checked as inline evidence is.

use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use sid_core::models::consent::{ClaimRequest, ClaimType};
use sid_core::models::{OfflineLimits, StatusRequirement};
use sid_storage::sqlite::SqliteBackend;

use super::*;
use crate::disclosure_request::{
    ClaimKind, ClaimLevel, ClaimSubscription, DisclosureRequest, RequestedClaim,
};
use crate::field_attestation::{FieldAttestation, FieldSource};
use crate::held_disclosure::{Condition, ConditionContext, HeldAnswer};
use crate::presentation::PresentationError;
use crate::test_support::{
    ISOLATED_FIELD_PURPOSE, Issued, Tree, attested, corporate_at, disclosed, hold_platform,
    organization_ca, organization_status, personal_at, source_authority,
};

const FIRST: &str = "nonce-of-the-first-entry";
const REPEAT: &str = "nonce-of-the-repeat-entry";
const DOMAIN: &str = "https://b.sid.example.com/federation/callback";
const EMAIL: &str = "alice@sid.example.com";
const GIVEN: &str = "Alice";
const SALT: [u8; 32] = [0x5a; 32];

const RELAXED: StatusPolicy = StatusPolicy {
    issuer: StatusRequirement::Offline(OfflineLimits::ANY),
    authorities: StatusRequirement::Offline(OfflineLimits::ANY),
};

fn source() -> Uuid {
    crate::test_support::ORGANIZATIONS[0]
}

fn recipient_org() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0b0b)
}

fn binding() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_7c1e_7b2a_9d4e_3f5a_6b7c_8d9e)
}

fn now_seconds() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// A snapshot holding the email at leaf 1 and the given name at leaf 2.
struct Snapshot {
    tree: Tree,
    email: [u8; 32],
    given: [u8; 32],
}

fn snapshot() -> Snapshot {
    let email = sid_crypto::profile_tree::field_leaf("v1", "email", &SALT, EMAIL.as_bytes());
    let given = sid_crypto::profile_tree::field_leaf("v1", "given_name", &SALT, GIVEN.as_bytes());
    let mut leaves = [[0u8; 32]; 16];
    for (index, leaf) in leaves.iter_mut().enumerate() {
        *leaf = [u8::try_from(index).unwrap() * 0x11; 32];
    }
    leaves[1] = email;
    leaves[2] = given;
    Snapshot {
        tree: Tree::new(&leaves),
        email,
        given,
    }
}

impl Snapshot {
    fn email(&self) -> serde_json::Value {
        disclosed(&self.tree, "v1", EMAIL, &SALT, 1, &self.email)
    }
    fn given(&self) -> serde_json::Value {
        disclosed(&self.tree, "v1", GIVEN, &SALT, 2, &self.given)
    }
}

/// The source's statement for the email committed as `leaf`, confirmed
/// `ago` seconds before now.
fn statement(source: FieldSource, leaf: [u8; 32], ago: i64) -> FieldAttestation {
    FieldAttestation {
        source,
        name: "email".into(),
        schema_version: "v1".into(),
        commitment: leaf,
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at: now_seconds() - ago,
        valid_until: None,
    }
}

async fn recipient() -> Recipient {
    let store = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
    let recipient =
        Recipient::new(store, ClassicalVerdict).with_isolated_field_purpose(ISOLATED_FIELD_PURPOSE);
    hold_platform(&recipient, 1, &[]).await;
    recipient
        .record_issuer_status(
            ContextAllocation::Development,
            source(),
            &organization_ca(source()),
            &[],
            &organization_status(source(), 1, &[]),
            SystemTime::now(),
        )
        .await
        .unwrap();
    recipient
}

fn passport(work: bool, root: [u8; 32]) -> Issued {
    if work {
        corporate_at(source(), binding(), recipient_org(), root)
    } else {
        personal_at(binding(), recipient_org(), root)
    }
}

fn own_source(work: bool) -> FieldSource {
    if work {
        FieldSource::Organization(source())
    } else {
        FieldSource::Platform
    }
}

/// The signed request of an entry with `nonce` asking `claims`, as B's
/// site signs it, offering `held` when given; the client is `client`.
fn request(
    claims: &[ClaimRequest],
    nonce: &str,
    client: &str,
    held: Option<[u8; 32]>,
) -> DisclosureRequest {
    use sid_core::models::consent as core;
    let mut requested: Vec<RequestedClaim> = claims
        .iter()
        .map(|claim| RequestedClaim {
            name: claim.claim_name.clone(),
            kind: match claim.claim_type {
                core::ClaimType::Data => ClaimKind::Data,
                core::ClaimType::Attestation => ClaimKind::Attestation,
            },
            level: match claim.level {
                core::ClaimLevel::Required => ClaimLevel::Required,
                core::ClaimLevel::Demanded => ClaimLevel::Demanded,
                core::ClaimLevel::Optional => ClaimLevel::Optional,
            },
            subscription: match claim.subscription {
                core::ClaimSubscription::None => ClaimSubscription::None,
                core::ClaimSubscription::Preferred => ClaimSubscription::Preferred,
                core::ClaimSubscription::Required => ClaimSubscription::Required,
            },
            justification: claim.justification.clone(),
            requires_verification: claim.requires_verification,
        })
        .collect();
    requested.sort_by(|a, b| a.name.cmp(&b.name));
    DisclosureRequest {
        organization: recipient_org(),
        site: Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_5157),
        issuer: "https://sid.example.com/i/a".into(),
        client_id: client.into(),
        redirect_uri: DOMAIN.into(),
        nonce: nonce.into(),
        state: "state-of-the-entry".into(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        not_after: now_seconds() + 300,
        claims: requested,
        held_disclosure: held,
        invitation: None,
    }
}

/// The condition of the repeat entry asking `claims` that offers `held`,
/// and the offered digest.
fn offer(held: &HeldAnswer, claims: &[ClaimRequest], client: &str) -> (Condition, [u8; 32]) {
    let unsigned = request(claims, REPEAT, client, None);
    let digest = held
        .condition(&ConditionContext {
            request: &unsigned,
            recipient: recipient_org(),
        })
        .expect("a readable held answer");
    let request = DisclosureRequest {
        held_disclosure: Some(digest),
        ..unsigned
    };
    (
        Condition {
            request,
            held: Some(held.clone()),
        },
        digest,
    )
}

/// The decision of a reference to `digest` at revision 1.
fn reference(digest: [u8; 32], complete: bool) -> serde_json::Value {
    json!({
        "revision": 1,
        "complete": complete,
        "reuse": URL_SAFE_NO_PAD.encode(digest),
    })
}

async fn accept(
    recipient: &Recipient,
    jws: &[u8],
    challenge: &str,
    claims: &[ClaimRequest],
    condition: Option<&Condition>,
) -> Result<AcceptedPresentation, RecipientError> {
    recipient
        .accept_presentation(
            jws,
            None,
            &Expected {
                recipient: recipient_org(),
                binding: None,
                challenge,
                domain: DOMAIN,
                claims,
                condition,
            },
            &RELAXED,
            SystemTime::now(),
        )
        .await
}

fn refused(result: Result<AcceptedPresentation, RecipientError>) -> PresentationError {
    match result {
        Err(RecipientError::Presentation(e)) => e,
        // Still a failed acceptance: the lost copy accepts no field.
        Err(RecipientError::HeldAnswerLost(_)) => PresentationError::HeldAnswerChanged,
        other => panic!("expected a refused presentation, got {other:?}"),
    }
}

// Each form of an email answered once inline is answered again by
// reference on a repeat entry asking exactly the same: the recipient
// resolves the reference against what it holds and gets the same proven
// value and evidence, with no value, salt, path or attestation sent again,
// on a Personal and a Work Profile. Bug prevented: a repeat entry that
// must carry every value and proof again, or a reference that yields less
// than the inline answer did.
#[tokio::test]
async fn each_form_is_answered_again_by_reference() {
    let recipient = recipient().await;
    let s = snapshot();
    for work in [false, true] {
        let issued = passport(work, s.tree.root());
        let evidence = statement(own_source(work), s.email, 3600);
        let forms = [
            (
                ClaimRequest::required("email", ClaimType::Data),
                (json!({ "email": s.email() }), json!({})),
            ),
            (
                ClaimRequest::required("email", ClaimType::Attestation),
                (
                    json!({}),
                    json!({ "email": attested(&evidence, Some((&s.tree, 1))) }),
                ),
            ),
            (
                ClaimRequest::required("email", ClaimType::Data).verified(),
                (
                    json!({ "email": s.email() }),
                    json!({ "email": attested(&evidence, None) }),
                ),
            ),
        ];
        for (claim, maps) in forms {
            let claims = vec![claim];
            let first = accept(
                &recipient,
                &issued.presentation_attesting(
                    FIRST,
                    DOMAIN,
                    maps,
                    json!({ "revision": 1, "complete": true }),
                ),
                FIRST,
                &claims,
                None,
            )
            .await
            .unwrap();
            let held = first.held.clone().expect("inline evidence is held");
            // The authority named is the certificate directly above the
            // passport, on the path that was verified.
            assert_eq!(held.source, work.then(|| source_authority(source())));

            let (condition, digest) = offer(&held, &claims, "b-site");
            let again = accept(
                &recipient,
                &issued.presentation_attesting(
                    REPEAT,
                    DOMAIN,
                    (json!({}), json!({})),
                    reference(digest, true),
                ),
                REPEAT,
                &claims,
                Some(&condition),
            )
            .await
            .unwrap();
            assert_eq!(again.disclosed, first.disclosed, "{work} {claims:?}");
            assert_eq!(again.attested, first.attested, "{work} {claims:?}");
            assert_eq!(again.held, None, "a reference carries nothing new to hold");
            assert_eq!(
                again.disclosure.and_then(|d| d.reuse),
                Some(digest),
                "the decision names the held answer"
            );
        }
    }
}

// A reference is accepted only where the recipient offered that very
// answer: not without an offered condition, not on an entry by identity
// alone, not beside inline evidence, not to another valid answer at the
// same revision and root, not for another request context, and not when
// the condition names another request than the pending one. Bug prevented:
// a presentation that points at whatever the recipient happens to hold, or
// substitutes other valid evidence under the same revision and root.
#[tokio::test]
async fn a_reference_names_only_the_offered_answer() {
    let recipient = recipient().await;
    let s = snapshot();
    let issued = passport(true, s.tree.root());
    let claims = vec![ClaimRequest::required("email", ClaimType::Data).verified()];
    let first_evidence = statement(own_source(true), s.email, 3600);
    let inline = |evidence: &FieldAttestation| {
        (
            json!({ "email": s.email() }),
            json!({ "email": attested(evidence, None) }),
        )
    };
    let held = accept(
        &recipient,
        &issued.presentation_attesting(
            FIRST,
            DOMAIN,
            inline(&first_evidence),
            json!({ "revision": 1, "complete": true }),
        ),
        FIRST,
        &claims,
        None,
    )
    .await
    .unwrap()
    .held
    .unwrap();
    let (condition, digest) = offer(&held, &claims, "b-site");
    let by_reference = issued.presentation_attesting(
        REPEAT,
        DOMAIN,
        (json!({}), json!({})),
        reference(digest, true),
    );

    // Not asked for: no condition with the pending entry.
    assert!(matches!(
        refused(accept(&recipient, &by_reference, REPEAT, &claims, None).await),
        PresentationError::Reference(_)
    ));
    // Identity alone.
    assert!(matches!(
        refused(accept(&recipient, &by_reference, REPEAT, &[], Some(&condition)).await),
        PresentationError::Reference(_)
    ));
    // Beside inline evidence: refused when the statement is read.
    let mixed = issued.presentation_attesting(
        REPEAT,
        DOMAIN,
        inline(&first_evidence),
        reference(digest, true),
    );
    assert!(matches!(
        refused(accept(&recipient, &mixed, REPEAT, &claims, Some(&condition)).await),
        PresentationError::Statement(_)
    ));

    // Another valid answer at the same revision and root: the same value
    // confirmed at another time. The recipient holds the first; a condition
    // over the second does not name it.
    let other = accept(
        &recipient,
        &issued.presentation_attesting(
            FIRST,
            DOMAIN,
            inline(&statement(own_source(true), s.email, 60)),
            json!({ "revision": 1, "complete": true }),
        ),
        FIRST,
        &claims,
        None,
    )
    .await
    .unwrap()
    .held
    .unwrap();
    assert_eq!((other.revision, other.root), (held.revision, held.root));
    let (_, other_digest) = offer(&other, &claims, "b-site");
    assert_ne!(other_digest, digest, "the evidence itself is named");
    let substituted = issued.presentation_attesting(
        REPEAT,
        DOMAIN,
        (json!({}), json!({})),
        reference(other_digest, true),
    );
    assert!(matches!(
        refused(accept(&recipient, &substituted, REPEAT, &claims, Some(&condition)).await),
        PresentationError::Reference(_)
    ));
    // The held answer replaced here since it was offered: the copy is lost,
    // not refused, so the entry can start again for the ordinary delivery.
    let swapped = Condition {
        request: condition.request.clone(),
        held: Some(other.clone()),
    };
    assert!(matches!(
        refused(accept(&recipient, &by_reference, REPEAT, &claims, Some(&swapped)).await),
        PresentationError::HeldAnswerChanged
    ));
    // The held answer lost entirely since the offer: the offer stays, so
    // the copy is lost, not a reference never asked for.
    let lost = Condition {
        request: condition.request.clone(),
        held: None,
    };
    assert!(matches!(
        refused(accept(&recipient, &by_reference, REPEAT, &claims, Some(&lost)).await),
        PresentationError::HeldAnswerChanged
    ));
    // A statement that is not the holder's answer to this entry (signed for
    // another challenge) is refused before any lost copy is considered.
    assert!(matches!(
        refused(accept(&recipient, &by_reference, FIRST, &claims, Some(&lost)).await),
        PresentationError::Context(_)
    ));
    // A reference to another answer than the offered one is refused even
    // after the copy was lost or replaced.
    for gone in [&lost, &swapped] {
        assert!(matches!(
            refused(accept(&recipient, &substituted, REPEAT, &claims, Some(gone)).await),
            PresentationError::Reference(_)
        ));
    }

    // The same answer offered in another request context (another client)
    // is another condition: the reference to the first is refused, though
    // the recipient still holds the answer.
    let (other_context, elsewhere) = offer(&held, &claims, "another-client");
    assert_ne!(elsewhere, digest, "the request context is named");
    assert!(matches!(
        refused(
            accept(
                &recipient,
                &by_reference,
                REPEAT,
                &claims,
                Some(&other_context)
            )
            .await
        ),
        PresentationError::Reference(_)
    ));

    // A condition of another request than the pending one: the pending
    // entry asks without the verification.
    let pending = vec![ClaimRequest::required("email", ClaimType::Data)];
    assert!(matches!(
        refused(
            accept(
                &recipient,
                &by_reference,
                REPEAT,
                &pending,
                Some(&condition)
            )
            .await
        ),
        PresentationError::Reference(_)
    ));
}

// A narrower repeat request reuses its own subset of a wider held answer:
// the recipient holds the email, the given name and a refusal of the
// family name, and the repeat asks only for the given name. The projection
// on that request matches with the refusal outside it ignored, and is not
// complete; a reference claiming the narrow answer complete is refused.
// Bug prevented: a refusal outside the new request blocking the match, or
// a narrow answer passed off as the whole snapshot.
#[tokio::test]
async fn a_narrow_repeat_reuses_its_subset_never_as_whole() {
    let recipient = recipient().await;
    let s = snapshot();
    let issued = passport(false, s.tree.root());
    let wide = vec![
        ClaimRequest::optional("email", ClaimType::Data),
        ClaimRequest::optional("family_name", ClaimType::Data),
        ClaimRequest::optional("given_name", ClaimType::Data),
    ];
    let held = accept(
        &recipient,
        &issued.presentation_answering(
            FIRST,
            DOMAIN,
            (
                json!({ "email": s.email(), "given_name": s.given() }),
                json!({}),
            ),
            json!({ "revision": 1, "complete": true }),
            &["family_name"],
        ),
        FIRST,
        &wide,
        None,
    )
    .await
    .unwrap()
    .held
    .unwrap();
    assert_eq!(held.declined_names(), vec!["family_name".to_owned()]);
    assert!(!held.declined[0].attestation, "refused as a value");

    let narrow = vec![ClaimRequest::optional("given_name", ClaimType::Data)];
    let (condition, digest) = offer(&held, &narrow, "b-site");
    let partial = accept(
        &recipient,
        &issued.presentation_attesting(
            REPEAT,
            DOMAIN,
            (json!({}), json!({})),
            reference(digest, false),
        ),
        REPEAT,
        &narrow,
        Some(&condition),
    )
    .await
    .unwrap();
    assert_eq!(partial.disclosed.len(), 1);
    assert_eq!(partial.disclosed[0].name, "given_name");
    assert_eq!(partial.disclosed[0].value, GIVEN);
    assert!(partial.declined.is_empty());

    let as_whole = issued.presentation_attesting(
        REPEAT,
        DOMAIN,
        (json!({}), json!({})),
        reference(digest, true),
    );
    assert!(matches!(
        refused(accept(&recipient, &as_whole, REPEAT, &narrow, Some(&condition)).await),
        PresentationError::Reference(_)
    ));
}

// A whole snapshot decides reviewed absent fields too: the recipient holds
// the email and an optional given name the holder had no value for, both
// in a whole answer. A repeat asking only for the email reuses it as a
// part, never as the whole, though every held piece of evidence answers
// that request; a reference claiming it whole is refused. Bug prevented:
// completeness inferred from the evidence held, so a narrow repeat is
// passed off as the whole snapshot, or never matches the source's honest
// partial answer and always resends the fields.
#[tokio::test]
async fn a_reviewed_absent_field_keeps_a_narrow_repeat_partial() {
    let recipient = recipient().await;
    let s = snapshot();
    let issued = passport(true, s.tree.root());
    let wide = vec![
        ClaimRequest::required("email", ClaimType::Data),
        ClaimRequest::optional("given_name", ClaimType::Data),
    ];
    let held = accept(
        &recipient,
        &issued.presentation_attesting(
            FIRST,
            DOMAIN,
            (json!({ "email": s.email() }), json!({})),
            json!({ "revision": 1, "complete": true }),
        ),
        FIRST,
        &wide,
        None,
    )
    .await
    .unwrap()
    .held
    .unwrap();
    assert!(held.complete && held.declined.is_empty());

    let narrow = vec![ClaimRequest::required("email", ClaimType::Data)];
    let unsigned = request(&narrow, REPEAT, "b-site", None);
    assert!(
        !held.projected(&unsigned).complete,
        "the given name was decided outside this request"
    );
    let (condition, digest) = offer(&held, &narrow, "b-site");
    let partial = accept(
        &recipient,
        &issued.presentation_attesting(
            REPEAT,
            DOMAIN,
            (json!({}), json!({})),
            reference(digest, false),
        ),
        REPEAT,
        &narrow,
        Some(&condition),
    )
    .await
    .unwrap();
    assert_eq!(partial.disclosed[0].value, EMAIL);
    let as_whole = issued.presentation_attesting(
        REPEAT,
        DOMAIN,
        (json!({}), json!({})),
        reference(digest, true),
    );
    assert!(matches!(
        refused(accept(&recipient, &as_whole, REPEAT, &narrow, Some(&condition)).await),
        PresentationError::Reference(_)
    ));
    // Asked again with both claims, it is whole again.
    let (whole_condition, whole_digest) = offer(&held, &wide, "b-site");
    let whole = accept(
        &recipient,
        &issued.presentation_attesting(
            REPEAT,
            DOMAIN,
            (json!({}), json!({})),
            reference(whole_digest, true),
        ),
        REPEAT,
        &wide,
        Some(&whole_condition),
    )
    .await
    .unwrap();
    assert_eq!(whole.disclosed.len(), 1);
}

// A held verified address does not answer a request for the confirmation
// alone: that form needs its own place at the root, so the held answer
// projects the claim as absent and its condition differs from that of a
// held confirmation alone. The source's answer then does not match and
// the delivery is ordinary. Bug prevented: a recipient treating a verified
// value's evidence as a confirmation without the value.
#[tokio::test]
async fn a_verified_value_is_no_confirmation_alone() {
    let recipient = recipient().await;
    let s = snapshot();
    let issued = passport(false, s.tree.root());
    let evidence = statement(FieldSource::Platform, s.email, 3600);
    let verified = vec![ClaimRequest::required("email", ClaimType::Data).verified()];
    let alone = vec![ClaimRequest::required("email", ClaimType::Attestation)];
    let held_verified = accept(
        &recipient,
        &issued.presentation_attesting(
            FIRST,
            DOMAIN,
            (
                json!({ "email": s.email() }),
                json!({ "email": attested(&evidence, None) }),
            ),
            json!({ "revision": 1, "complete": true }),
        ),
        FIRST,
        &verified,
        None,
    )
    .await
    .unwrap()
    .held
    .unwrap();
    let held_alone = accept(
        &recipient,
        &issued.presentation_attesting(
            FIRST,
            DOMAIN,
            (
                json!({}),
                json!({ "email": attested(&evidence, Some((&s.tree, 1))) }),
            ),
            json!({ "revision": 1, "complete": true }),
        ),
        FIRST,
        &alone,
        None,
    )
    .await
    .unwrap()
    .held
    .unwrap();
    let asking_alone = request(&alone, REPEAT, "b-site", None);
    let projected = held_verified.projected(&asking_alone);
    assert!(projected.disclosed_fields.is_empty(), "no address");
    assert!(
        projected.attestations.is_empty(),
        "no confirmation alone held"
    );
    assert_ne!(
        offer(&held_verified, &alone, "b-site").1,
        offer(&held_alone, &alone, "b-site").1
    );
}

// The evidence held under a reference is checked now, as inline evidence
// is: a field signer withdrawn after the answer was held refuses the
// reference. Bug prevented: a held confirmation trusted on its first
// acceptance after its signer was revoked.
#[tokio::test]
async fn a_withdrawn_signer_refuses_its_held_evidence() {
    let recipient = recipient().await;
    let s = snapshot();
    let issued = passport(true, s.tree.root());
    let claims = vec![ClaimRequest::required("email", ClaimType::Attestation)];
    let evidence = statement(own_source(true), s.email, 3600);
    let held = accept(
        &recipient,
        &issued.presentation_attesting(
            FIRST,
            DOMAIN,
            (
                json!({}),
                json!({ "email": attested(&evidence, Some((&s.tree, 1))) }),
            ),
            json!({ "revision": 1, "complete": true }),
        ),
        FIRST,
        &claims,
        None,
    )
    .await
    .unwrap()
    .held
    .unwrap();
    // The organization withdraws the field signer.
    recipient
        .record_issuer_status(
            ContextAllocation::Development,
            source(),
            &organization_ca(source()),
            &[],
            &organization_status(source(), 2, &[crate::test_support::FIELD_SIGNER_SERIAL]),
            SystemTime::now(),
        )
        .await
        .unwrap();
    let (condition, digest) = offer(&held, &claims, "b-site");
    let result = accept(
        &recipient,
        &issued.presentation_attesting(
            REPEAT,
            DOMAIN,
            (json!({}), json!({})),
            reference(digest, true),
        ),
        REPEAT,
        &claims,
        Some(&condition),
    )
    .await;
    assert!(
        matches!(
            result,
            Err(RecipientError::Presentation(
                PresentationError::Attestation(..)
            ))
        ),
        "{result:?}"
    );
}
