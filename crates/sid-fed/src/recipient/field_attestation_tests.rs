// SPDX-License-Identifier: AGPL-3.0-only
//! A recipient's acceptance of a field's source evidence: the three forms
//! of an email request at B, on a Personal and a Work Profile, with real
//! certificates of the fixture platform.

use std::time::SystemTime;

use serde_json::json;
use sid_core::models::consent::{ClaimRequest, ClaimType};
use sid_core::models::{OfflineLimits, StatusRequirement};
use sid_storage::sqlite::SqliteBackend;

use super::*;
use crate::field_attestation::{FieldAttestation, FieldSource};
use crate::presentation::PresentationError;
use crate::test_support::{
    FIELD_SIGNER_SERIAL, ISOLATED_FIELD_PURPOSE, Issued, Tree, attested, attested_by, corporate_at,
    disclosed, field_signer_under, hold_platform, organization_ca, organization_status,
    personal_at,
};

const CHALLENGE: &str = "nonce-of-the-pending-entry";
const DOMAIN: &str = "https://b.sid.example.com/federation/callback";
const EMAIL: &str = "alice@sid.example.com";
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

/// A snapshot holding the email at leaf 1, the rest padding.
fn snapshot() -> (Tree, [u8; 32]) {
    let leaf = sid_crypto::profile_tree::field_leaf("v1", "email", &SALT, EMAIL.as_bytes());
    let mut leaves = [[0u8; 32]; 16];
    leaves[1] = leaf;
    for (index, padding) in leaves.iter_mut().enumerate() {
        if index != 1 {
            *padding = [u8::try_from(index).unwrap() * 0x11; 32];
        }
    }
    (Tree::new(&leaves), leaf)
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

/// The source's statement for the email committed as `leaf`.
fn statement(source: FieldSource, leaf: [u8; 32]) -> FieldAttestation {
    FieldAttestation {
        source,
        name: "email".into(),
        schema_version: "v1".into(),
        commitment: leaf,
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at: now_seconds() - 3600,
        valid_until: None,
    }
}

/// The recipient holding the fixture platform and, for a Work source, its
/// organization's list, accepting signers under the isolated purpose.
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

/// The passport of the Personal or the Work Profile certifying `root`.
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

fn asking(claim: ClaimRequest) -> Vec<ClaimRequest> {
    vec![claim]
}

async fn accept(
    recipient: &Recipient,
    jws: &[u8],
    claims: &[ClaimRequest],
) -> Result<AcceptedPresentation, RecipientError> {
    recipient
        .accept_presentation(
            jws,
            None,
            &Expected {
                recipient: recipient_org(),
                binding: None,
                challenge: CHALLENGE,
                domain: DOMAIN,
                claims,
                condition: None,
            },
            &RELAXED,
            SystemTime::now(),
        )
        .await
}

fn decision() -> serde_json::Value {
    json!({ "revision": 1, "complete": true })
}

// The three forms of an email request are each answered as the request
// asks, on a Personal Profile (the platform's signer) and a Work Profile
// (its organization's signer): the value alone by its opening; the
// confirmation alone by the source's evidence, its commitment proven at
// the certified root, with no address or salt; the verified value by its
// opening and the source's evidence for that same commitment. Bug
// prevented: a recipient that cannot receive a confirmation, or receives
// an address where only its confirmation was asked.
#[tokio::test]
async fn each_form_of_an_email_request_is_answered_as_asked() {
    let recipient = recipient().await;
    let (tree, leaf) = snapshot();
    let value = || json!({ "email": disclosed(&tree, "v1", EMAIL, &SALT, 1, &leaf) });
    for work in [false, true] {
        let issued = passport(work, tree.root());
        let evidence = statement(own_source(work), leaf);

        let data = accept(
            &recipient,
            &issued.presentation_attesting(CHALLENGE, DOMAIN, (value(), json!({})), decision()),
            &asking(ClaimRequest::required("email", ClaimType::Data)),
        )
        .await
        .unwrap();
        assert_eq!(data.disclosed[0].value, EMAIL);
        assert!(data.attested.is_empty());

        let alone = accept(
            &recipient,
            &issued.presentation_attesting(
                CHALLENGE,
                DOMAIN,
                (
                    json!({}),
                    json!({ "email": attested(&evidence, Some((&tree, 1))) }),
                ),
                decision(),
            ),
            &asking(ClaimRequest::required("email", ClaimType::Attestation)),
        )
        .await
        .unwrap();
        assert!(alone.disclosed.is_empty(), "no address for a confirmation");
        assert_eq!(alone.attested.len(), 1);
        assert!(alone.attested[0].alone);
        assert_eq!(alone.attested[0].source, own_source(work));
        assert_eq!(alone.attested[0].method, "email_code");

        let verified = accept(
            &recipient,
            &issued.presentation_attesting(
                CHALLENGE,
                DOMAIN,
                (value(), json!({ "email": attested(&evidence, None) })),
                decision(),
            ),
            &asking(ClaimRequest::required("email", ClaimType::Data).verified()),
        )
        .await
        .unwrap();
        assert_eq!(verified.disclosed[0].value, EMAIL);
        assert!(!verified.attested[0].alone);
    }
}

// Each form needs exactly its evidence: a bare value answers neither a
// confirmation nor a verified value; a confirmation answers no value; a
// required one missing is named. Bug prevented: a verified value
// downgraded to a bare address, or evidence accepted for a request that
// asked for none.
#[tokio::test]
async fn a_form_is_not_answered_by_another() {
    let recipient = recipient().await;
    let (tree, leaf) = snapshot();
    let issued = passport(false, tree.root());
    let evidence = statement(FieldSource::Platform, leaf);
    let value = json!({ "email": disclosed(&tree, "v1", EMAIL, &SALT, 1, &leaf) });
    let alone = json!({ "email": attested(&evidence, Some((&tree, 1))) });
    let bare =
        issued.presentation_attesting(CHALLENGE, DOMAIN, (value.clone(), json!({})), decision());
    let confirmation =
        issued.presentation_attesting(CHALLENGE, DOMAIN, (json!({}), alone), decision());
    let refused = [
        (
            bare.clone(),
            ClaimRequest::required("email", ClaimType::Attestation),
        ),
        (
            bare,
            ClaimRequest::required("email", ClaimType::Data).verified(),
        ),
        (
            confirmation.clone(),
            ClaimRequest::required("email", ClaimType::Data),
        ),
        (
            confirmation,
            ClaimRequest::optional("email", ClaimType::Data).verified(),
        ),
    ];
    for (jws, claim) in refused {
        assert!(
            accept(&recipient, &jws, &asking(claim.clone()))
                .await
                .is_err(),
            "{claim:?}"
        );
    }
}

// The evidence is the passport's source's, for the certified field: another
// source, a signer of another purpose or issued by another authority,
// another commitment, a commitment not at the root, a value other than the
// attested one, a future or expired confirmation, a signature by another
// key, or a withdrawn signer is refused, even for a voluntary claim. Bug
// prevented: an organization, a relay or a site attesting another
// source's field, or a stale or substituted confirmation accepted.
#[tokio::test]
async fn evidence_is_accepted_only_from_the_source_for_the_certified_field() {
    let recipient = recipient().await;
    let (tree, leaf) = snapshot();
    let work = passport(true, tree.root());
    let personal = passport(false, tree.root());
    let voluntary = asking(ClaimRequest::optional("email", ClaimType::Attestation));
    let present = |issued: &Issued, entry: serde_json::Value| {
        issued.presentation_attesting(
            CHALLENGE,
            DOMAIN,
            (json!({}), json!({ "email": entry })),
            decision(),
        )
    };
    let own = statement(FieldSource::Organization(source()), leaf);
    // The baseline is accepted.
    accept(
        &recipient,
        &present(&work, attested(&own, Some((&tree, 1)))),
        &voluntary,
    )
    .await
    .unwrap();

    let other_org = crate::test_support::ORGANIZATIONS[2];
    let mut future = own.clone();
    future.verified_at = now_seconds() + 3600;
    let mut expired = own.clone();
    expired.valid_until = Some(now_seconds() - 60);
    let mut other_commitment = own.clone();
    other_commitment.commitment = [0x99; 32];
    let (participant_purpose, participant_chain) = field_signer_under(
        FieldSource::Organization(source()),
        crate::purpose::DEVELOPMENT_PURPOSES.federation_participant,
    );
    let (platform_signer, platform_chain) =
        field_signer_under(FieldSource::Platform, ISOLATED_FIELD_PURPOSE);
    let refused = [
        // The platform's statement for a Work Profile, and the reverse.
        (
            "source",
            present(
                &work,
                attested(&statement(FieldSource::Platform, leaf), Some((&tree, 1))),
            ),
        ),
        (
            "source",
            present(&personal, attested(&own, Some((&tree, 1)))),
        ),
        // Another organization's statement and signer.
        (
            "organization",
            present(
                &work,
                attested(
                    &statement(FieldSource::Organization(other_org), leaf),
                    Some((&tree, 1)),
                ),
            ),
        ),
        // The organization's statement signed under the platform's signer.
        (
            "issuer",
            present(
                &work,
                attested_by(&own, (&platform_signer, &platform_chain), Some((&tree, 1))),
            ),
        ),
        // A signer certified for another purpose.
        (
            "purpose",
            present(
                &work,
                attested_by(
                    &own,
                    (&participant_purpose, &participant_chain),
                    Some((&tree, 1)),
                ),
            ),
        ),
        (
            "commitment",
            present(&work, attested(&other_commitment, Some((&tree, 1)))),
        ),
        ("path", present(&work, attested(&own, Some((&tree, 2))))),
        (
            "future",
            present(&work, attested(&future, Some((&tree, 1)))),
        ),
        (
            "expired",
            present(&work, attested(&expired, Some((&tree, 1)))),
        ),
    ];
    for (what, jws) in refused {
        let outcome = accept(&recipient, &jws, &voluntary).await;
        assert!(
            matches!(
                outcome,
                Err(RecipientError::Presentation(
                    PresentationError::Attestation(..)
                ))
            ),
            "{what}: {outcome:?}"
        );
    }

    // A verified value whose evidence attests another value.
    let other_value_leaf =
        sid_crypto::profile_tree::field_leaf("v1", "email", &SALT, b"mallory@sid.example.com");
    let verified = work.presentation_attesting(
        CHALLENGE,
        DOMAIN,
        (
            json!({ "email": disclosed(&tree, "v1", EMAIL, &SALT, 1, &leaf) }),
            json!({ "email": attested(&statement(FieldSource::Organization(source()), other_value_leaf), None) }),
        ),
        decision(),
    );
    assert!(matches!(
        accept(
            &recipient,
            &verified,
            &asking(ClaimRequest::optional("email", ClaimType::Data).verified())
        )
        .await,
        Err(RecipientError::Presentation(
            PresentationError::Attestation(..)
        ))
    ));

    // The organization withdraws its signer: its statements stand no more.
    recipient
        .record_issuer_status(
            ContextAllocation::Development,
            source(),
            &organization_ca(source()),
            &[],
            &organization_status(source(), 2, &[FIELD_SIGNER_SERIAL]),
            SystemTime::now(),
        )
        .await
        .unwrap();
    assert!(matches!(
        accept(
            &recipient,
            &present(&work, attested(&own, Some((&tree, 1)))),
            &voluntary
        )
        .await,
        Err(RecipientError::Presentation(
            PresentationError::Attestation(..)
        ))
    ));
}

/// The classical verdict, counting the certificate paths it validated.
#[derive(Default)]
struct CountingPaths(std::sync::atomic::AtomicUsize);

impl Verdict for CountingPaths {
    type Path<'a> = Classical;

    fn path(&self) -> Classical {
        self.0.fetch_add(1, Ordering::Relaxed);
        Classical
    }

    fn status(&self, crl: &[u8], issuer: &[u8]) -> Result<IssuedStatus, StatusError> {
        ClassicalVerdict.status(crl, issuer)
    }

    fn proof(&self, envelope: &Envelope, certificate: &[u8]) -> Result<(), PresentationError> {
        ClassicalVerdict.proof(envelope, certificate)
    }
}

// A passport accepted before saves only the validation of its path: on that
// same passport a correctly signed presentation whose disclosed field has
// another value, salt, position or sibling is refused, and the untouched
// field and identity alone are accepted still. Bug prevented: a disclosed
// field taken as proven because its passport was already accepted.
#[tokio::test]
async fn a_tampered_field_is_refused_on_an_already_accepted_passport() {
    use crate::disclosure::DisclosureError;
    let store = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
    let recipient = Recipient::new(store, CountingPaths::default());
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
    let (tree, leaf) = snapshot();
    let good = disclosed(&tree, "v1", EMAIL, &SALT, 1, &leaf);
    let changed = |member: &str, value: serde_json::Value| {
        let mut field = good.clone();
        field[member] = value;
        field
    };
    let mut siblings = good["merkle_proof"].clone();
    siblings[2] = json!(format!("0x{}", hex::encode([0u8; 32])));
    let commitment = || DisclosureError::Commitment("email".into());
    let inclusion = || DisclosureError::Inclusion("email".into());
    let tampered = [
        (
            changed("value", json!("mallory@sid.example.com")),
            commitment(),
        ),
        (
            changed("salt", json!(format!("0x{}", hex::encode([0x5b; 32])))),
            commitment(),
        ),
        (changed("leaf_index", json!(2)), inclusion()),
        (changed("merkle_proof", siblings), inclusion()),
    ];
    let asked = asking(ClaimRequest::required("email", ClaimType::Data));
    for work in [false, true] {
        let issued = passport(work, tree.root());
        let answer = |fields: serde_json::Value, decided: serde_json::Value| {
            issued.presentation_attesting(CHALLENGE, DOMAIN, (fields, json!({})), decided)
        };
        let recipient = &recipient;
        let accept = |jws: Vec<u8>, claims: Vec<ClaimRequest>| async move {
            recipient
                .accept_presentation(
                    &jws,
                    None,
                    &Expected {
                        recipient: recipient_org(),
                        binding: None,
                        challenge: CHALLENGE,
                        domain: DOMAIN,
                        claims: &claims,
                        condition: None,
                    },
                    &RELAXED,
                    SystemTime::now(),
                )
                .await
        };
        let whole = || answer(json!({ "email": good.clone() }), decision());
        let before = recipient.verdict.0.load(Ordering::Relaxed);
        let first = accept(whole(), asked.clone()).await.unwrap();
        assert_eq!(first.disclosed[0].value, EMAIL);
        let validated = recipient.verdict.0.load(Ordering::Relaxed);
        assert!(validated > before, "a new passport's path is validated");

        for (field, reason) in &tampered {
            let refused = accept(answer(json!({ "email": field }), decision()), asked.clone())
                .await
                .unwrap_err();
            assert!(
                matches!(
                    &refused,
                    RecipientError::Presentation(PresentationError::Disclosure(e)) if e == reason
                ),
                "{refused:?}, expected {reason:?}"
            );
        }
        assert_eq!(accept(whole(), asked.clone()).await.unwrap(), first);
        let identity = accept(answer(json!({}), serde_json::Value::Null), Vec::new())
            .await
            .unwrap();
        assert!(identity.disclosed.is_empty());
        assert_eq!(
            recipient.verdict.0.load(Ordering::Relaxed),
            validated,
            "the accepted path was reused throughout"
        );
    }
}

/// The classical verdict, recording each certificate a proof was checked
/// against.
#[derive(Default)]
struct Recording(std::sync::Mutex<Vec<Vec<u8>>>);

impl Verdict for Recording {
    type Path<'a> = Classical;

    fn path(&self) -> Classical {
        Classical
    }

    fn status(&self, crl: &[u8], issuer: &[u8]) -> Result<IssuedStatus, StatusError> {
        ClassicalVerdict.status(crl, issuer)
    }

    fn proof(&self, envelope: &Envelope, certificate: &[u8]) -> Result<(), PresentationError> {
        self.0.lock().unwrap().push(certificate.to_vec());
        ClassicalVerdict.proof(envelope, certificate)
    }
}

// The source's signature is checked by the composition's verdict, as the
// holder's is: a composition requiring its own algorithms for the holder
// requires them for the source too. Bug prevented: a private composition
// whose policy requires an ML-DSA-65 proof accepting a source statement on
// ES256 alone.
#[tokio::test]
async fn the_sources_signature_is_checked_by_the_compositions_verdict() {
    let store = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
    let recipient = Recipient::new(store, Recording::default())
        .with_isolated_field_purpose(ISOLATED_FIELD_PURPOSE);
    hold_platform(&recipient, 1, &[]).await;
    let (tree, leaf) = snapshot();
    let issued = passport(false, tree.root());
    let jws = issued.presentation_attesting(
        CHALLENGE,
        DOMAIN,
        (
            json!({}),
            json!({ "email": attested(&statement(FieldSource::Platform, leaf), Some((&tree, 1))) }),
        ),
        decision(),
    );
    recipient
        .accept_presentation(
            &jws,
            None,
            &Expected {
                recipient: recipient_org(),
                binding: None,
                challenge: CHALLENGE,
                domain: DOMAIN,
                claims: &asking(ClaimRequest::optional("email", ClaimType::Attestation)),
                condition: None,
            },
            &RELAXED,
            SystemTime::now(),
        )
        .await
        .unwrap();
    let (signer, _) = field_signer_under(FieldSource::Platform, ISOLATED_FIELD_PURPOSE);
    let checked = recipient.verdict.0.lock().unwrap().clone();
    assert_eq!(checked.len(), 2, "the holder's proof and the source's");
    assert!(checked.contains(&signer));
}

// Without an assigned purpose, as in every deployed allocation today, no
// signer is accepted: the evidence is refused, not ignored. Bug prevented:
// a field attestation accepted under a purpose number nobody assigned.
#[tokio::test]
async fn no_evidence_is_accepted_without_an_assigned_purpose() {
    let store = Arc::new(SqliteBackend::new_in_memory().await.unwrap());
    let recipient = Recipient::new(store, ClassicalVerdict);
    hold_platform(&recipient, 1, &[]).await;
    let (tree, leaf) = snapshot();
    let jws = passport(false, tree.root()).presentation_attesting(
        CHALLENGE,
        DOMAIN,
        (
            json!({}),
            json!({ "email": attested(&statement(FieldSource::Platform, leaf), Some((&tree, 1))) }),
        ),
        decision(),
    );
    assert!(matches!(
        accept(
            &recipient,
            &jws,
            &asking(ClaimRequest::optional("email", ClaimType::Attestation))
        )
        .await,
        Err(RecipientError::Presentation(
            PresentationError::Attestation(..)
        ))
    ));
}
