// SPDX-License-Identifier: AGPL-3.0-only
//! What an installation keeps of the disclosure an admitted outside identity
//! presented, under its local Federated reference record.

use sid_core::models::admitted_disclosure::{
    AdmittedDisclosure, AdmittedValue, FieldEvidence, KeptClaim, Merged, Presented, PresentedUse,
    SourceAuthority, UseDecision,
};
use sid_core::models::{
    NewRegistration, Principal, Profile, ProfileId, ProfileType, RegistrationTarget,
    SourceRecording,
};
use sid_plugin::storage::StorageBackend;
use uuid::Uuid;

use super::{create_test_profile, test_audit};

/// A local Federated reference record of a fresh outside identity.
async fn local_reference(backend: &dyn StorageBackend) -> ProfileId {
    let mut profile = Profile::new(None::<&str>);
    profile.profile_type = ProfileType::Federated;
    let issuer = format!(
        "https://issuer{}.sid.example.com/i/r",
        Uuid::now_v7().simple()
    );
    let principal =
        Principal::new_federated_subject(profile.id, &issuer, &Uuid::now_v7().to_string());
    backend
        .register_profile(
            &NewRegistration {
                profile: profile.clone(),
                principal,
                email: None,
                phone: None,
                credential: None,
                source: None,
                target: RegistrationTarget::NewProfile,
                history: None,
                enrollment: None,
                source_recording: SourceRecording::AsGiven,
                webauthn_user_handle: None,
            },
            test_audit(),
        )
        .await
        .unwrap();
    profile.id
}

/// A value proven with its opening, kept as the presentation carried it:
/// every scenario below also keeps and reads back that exact evidence.
fn value(name: &str, value: &str) -> AdmittedValue {
    AdmittedValue {
        schema_version: "v1".into(),
        name: name.into(),
        value: Some(value.into()),
        verification: None,
        evidence: FieldEvidence {
            disclosed: Some(format!("{{\"opening\":\"{name}={value}\"}}").into_bytes()),
            ..FieldEvidence::default()
        },
    }
}

fn snapshot(
    local_reference: ProfileId,
    revision: u64,
    complete: bool,
    values: Vec<AdmittedValue>,
) -> AdmittedDisclosure {
    AdmittedDisclosure {
        local_reference,
        revision,
        complete,
        root: [u8::try_from(revision).unwrap(); 32],
        assurance: 2,
        values,
        decisions: Vec::new(),
        source: Some(source()),
    }
}

/// The organization and authority every scenario's Binding comes from: a
/// Corporate one, so the source is stored and read back.
fn source() -> SourceAuthority {
    SourceAuthority {
        organization: Uuid::from_u128(0x0192_f3a4_7c1e_7b2a_9d4e_3f5a_6b7c_0a0a),
        certificate: [0x5c; 32],
    }
}

/// Merge `presented` into what is kept and keep the result, as an admission
/// does; the kept snapshot after it.
async fn admit(
    backend: &dyn StorageBackend,
    local_reference: ProfileId,
    presented: Presented,
) -> Option<AdmittedDisclosure> {
    let kept = backend.admitted_disclosure(local_reference).await.unwrap();
    if let Merged::Replaced(next) =
        AdmittedDisclosure::merge(local_reference, kept.as_ref(), presented).unwrap()
    {
        assert!(
            backend
                .set_admitted_disclosure(&next, kept.as_ref(), test_audit())
                .await
                .unwrap()
        );
    }
    backend.admitted_disclosure(local_reference).await.unwrap()
}

fn presented(revision: u64, complete: bool, values: Vec<AdmittedValue>) -> Presented {
    Presented {
        revision,
        complete,
        root: [u8::try_from(revision).unwrap(); 32],
        assurance: 2,
        values,
        decision: None,
        source: Some(source()),
        by_reference: false,
    }
}

/// A snapshot reads back exactly as kept, values byte for byte and in name
/// order; one reference's snapshot is not another's; the entries of one
/// holder, in the order they reach the installation, keep what the holder
/// decided: a part adds, the lost whole completes, a newer part keeps
/// nothing of the older revision, a late answer undoes nothing. Bug
/// prevented: a value read back altered, a partial entry erasing what it did
/// not show, or an old answer rolling a newer decision back in the store.
pub async fn test_admitted_disclosure_keeps_the_holders_decisions(backend: &dyn StorageBackend) {
    let reference = local_reference(backend).await;
    let other = local_reference(backend).await;
    assert_eq!(backend.admitted_disclosure(reference).await.unwrap(), None);

    let name = value("given_name", "Дмитрий");
    // A value with its source's verification, read back with it.
    let phone = AdmittedValue {
        verification: Some(
            sid_core::models::admitted_disclosure::AdmittedVerification {
                method: "sms_code".into(),
                assurance_level: "basic".into(),
                verified_at: 1_771_063_200,
                valid_until: Some(1_802_599_200),
            },
        ),
        ..value("phone_number", "+380501234567")
    };
    let empty = value("nickname", "");
    // A field confirmed alone, without its value.
    let confirmed = AdmittedValue {
        value: None,
        verification: Some(
            sid_core::models::admitted_disclosure::AdmittedVerification {
                method: "email_code".into(),
                assurance_level: "basic".into(),
                verified_at: 1_771_063_200,
                valid_until: None,
            },
        ),
        evidence: FieldEvidence {
            confirmed: Some(b"{\"statement\":\"email confirmed\",\"leaf_index\":1}".to_vec()),
            ..FieldEvidence::default()
        },
        ..value("email", "")
    };

    // A part of revision 1, then the rest of it, then the lost whole.
    let kept = admit(backend, reference, presented(1, false, vec![phone.clone()])).await;
    assert_eq!(
        kept,
        Some(snapshot(reference, 1, false, vec![phone.clone()]))
    );
    let kept = admit(backend, reference, presented(1, false, vec![name.clone()])).await;
    assert_eq!(
        kept,
        Some(snapshot(
            reference,
            1,
            false,
            vec![name.clone(), phone.clone()]
        ))
    );
    let whole = vec![confirmed, name.clone(), empty.clone(), phone.clone()];
    let kept = admit(backend, reference, presented(1, true, whole.clone())).await;
    assert_eq!(kept, Some(snapshot(reference, 1, true, whole.clone())));

    // The facts kept, their exact evidence lost: the same revision's
    // ordinary delivery restores it without changing any fact.
    let bare: Vec<AdmittedValue> = whole
        .iter()
        .map(|field| AdmittedValue {
            evidence: FieldEvidence::default(),
            ..field.clone()
        })
        .collect();
    let lost = snapshot(reference, 1, true, bare);
    assert!(
        backend
            .set_admitted_disclosure(&lost, kept.as_ref(), test_audit())
            .await
            .unwrap()
    );
    let kept = admit(backend, reference, presented(1, true, whole.clone())).await;
    assert_eq!(kept, Some(snapshot(reference, 1, true, whole.clone())));

    // The holder's decision for the use the entry continued, what it
    // answered and what it refused, is kept with the revision and read back
    // exactly.
    let asked = |name: &str| KeptClaim {
        name: name.into(),
        attestation: false,
        requires_verification: false,
    };
    let (family_name, phone_number) = (asked("family_name"), asked(&phone.name));
    let kept = admit(
        backend,
        reference,
        Presented {
            decision: Some(PresentedUse {
                scope: [9; 32],
                asked: vec![family_name.clone(), phone_number.clone()],
                declined: vec![family_name.clone()],
            }),
            ..presented(1, false, vec![phone.clone()])
        },
    )
    .await;
    assert_eq!(
        kept,
        Some(AdmittedDisclosure {
            decisions: vec![UseDecision {
                scope: [9; 32],
                whole_for: None,
                answered: vec![phone_number],
                declined: vec![family_name],
            }],
            ..snapshot(reference, 1, true, whole.clone())
        })
    );

    // Another reference keeps its own, and reads none until then.
    assert_eq!(backend.admitted_disclosure(other).await.unwrap(), None);
    let kept_other = admit(backend, other, presented(3, true, vec![name.clone()])).await;
    assert_eq!(
        kept_other,
        Some(snapshot(other, 3, true, vec![name.clone()]))
    );

    // A newer part keeps nothing of revision 1; a late whole of revision 1
    // undoes nothing.
    let kept = admit(backend, reference, presented(2, false, vec![phone.clone()])).await;
    assert_eq!(
        kept,
        Some(snapshot(reference, 2, false, vec![phone.clone()]))
    );
    let kept = admit(backend, reference, presented(1, true, whole)).await;
    assert_eq!(kept, Some(snapshot(reference, 2, false, vec![phone])));

    // A whole replacement with nothing shared keeps an empty snapshot, under
    // the authority that succeeded the organization's earlier one.
    let successor = Some(SourceAuthority {
        certificate: [0x5d; 32],
        ..source()
    });
    let replacement = Presented {
        source: successor,
        ..presented(3, true, Vec::new())
    };
    let kept = admit(backend, reference, replacement).await;
    assert_eq!(
        kept,
        Some(AdmittedDisclosure {
            source: successor,
            ..snapshot(reference, 3, true, Vec::new())
        })
    );
    // A Personal Binding's snapshot has no source.
    let personal = local_reference(backend).await;
    let unsourced = AdmittedDisclosure {
        source: None,
        ..snapshot(personal, 1, true, Vec::new())
    };
    assert!(
        backend
            .set_admitted_disclosure(&unsourced, None, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(
        backend.admitted_disclosure(personal).await.unwrap(),
        Some(unsourced)
    );
    assert_eq!(
        backend.admitted_disclosure(other).await.unwrap(),
        kept_other
    );
}

/// A write replaces only the snapshot its writer read: of concurrent first
/// admissions exactly one is kept, a stale write is refused without an
/// error, and of two admissions merged from the same read only one lands.
/// Bug prevented: two entries racing, the later commit silently dropping
/// the values the other one proved.
pub async fn test_admitted_disclosure_replaces_only_what_was_read(backend: &dyn StorageBackend) {
    let reference = local_reference(backend).await;
    let attempts = [
        snapshot(reference, 1, false, vec![value("given_name", "a")]),
        snapshot(reference, 1, false, vec![value("given_name", "b")]),
        snapshot(reference, 1, false, vec![value("given_name", "c")]),
    ];
    let outcomes = futures::future::join_all(
        attempts
            .iter()
            .map(|written| backend.set_admitted_disclosure(written, None, test_audit())),
    )
    .await;
    let landed: Vec<bool> = outcomes
        .into_iter()
        .map(|outcome| outcome.expect("a refused first write is not a failure"))
        .collect();
    assert_eq!(landed.iter().filter(|l| **l).count(), 1, "{landed:?}");
    let first = attempts[landed.iter().position(|l| *l).unwrap()].clone();
    assert_eq!(
        backend.admitted_disclosure(reference).await.unwrap(),
        Some(first.clone())
    );

    let next = snapshot(reference, 2, true, Vec::new());
    for stale in [None, Some(snapshot(reference, 1, true, Vec::new()))] {
        assert!(
            !backend
                .set_admitted_disclosure(&next, stale.as_ref(), test_audit())
                .await
                .unwrap(),
            "{stale:?}"
        );
    }
    let (one, other) = (
        snapshot(reference, 2, true, vec![value("family_name", "x")]),
        snapshot(reference, 3, true, Vec::new()),
    );
    let (a, b) = tokio::join!(
        backend.set_admitted_disclosure(&one, Some(&first), test_audit()),
        backend.set_admitted_disclosure(&other, Some(&first), test_audit()),
    );
    let landed = [a.unwrap(), b.unwrap()];
    assert_eq!(landed.iter().filter(|l| **l).count(), 1, "{landed:?}");
    assert_eq!(
        backend.admitted_disclosure(reference).await.unwrap(),
        Some(if landed[0] { one } else { other })
    );
}

/// Only a local Federated reference keeps a disclosure: a local Profile and
/// an absent one are refused, as is a snapshot outside its bounds, and
/// nothing is kept. Deleting the reference removes its snapshot. Bug
/// prevented: outside values attached to an own account, or left behind
/// after the reference they belonged to is gone.
pub async fn test_admitted_disclosure_belongs_to_a_federated_reference(
    backend: &dyn StorageBackend,
) {
    let own = create_test_profile("admitted-own");
    backend.create_profile(&own, test_audit()).await.unwrap();
    for refused in [own.id, ProfileId::generate()] {
        assert!(matches!(
            backend
                .set_admitted_disclosure(
                    &snapshot(refused, 1, true, Vec::new()),
                    None,
                    test_audit()
                )
                .await,
            Err(sid_core::Error::Validation(_))
        ));
        assert_eq!(backend.admitted_disclosure(refused).await.unwrap(), None);
    }

    let reference = local_reference(backend).await;
    let unordered = vec![value("phone_number", "1"), value("given_name", "2")];
    for refused in [
        snapshot(reference, 1, true, unordered),
        AdmittedDisclosure {
            revision: 0,
            ..snapshot(reference, 1, true, Vec::new())
        },
    ] {
        assert!(matches!(
            backend
                .set_admitted_disclosure(&refused, None, test_audit())
                .await,
            Err(sid_core::Error::Validation(_))
        ));
    }
    assert_eq!(backend.admitted_disclosure(reference).await.unwrap(), None);

    let kept = snapshot(reference, 1, true, vec![value("given_name", "a")]);
    assert!(
        backend
            .set_admitted_disclosure(&kept, None, test_audit())
            .await
            .unwrap()
    );
    backend
        .delete_profile(reference, test_audit())
        .await
        .unwrap();
    assert_eq!(backend.admitted_disclosure(reference).await.unwrap(), None);
}
