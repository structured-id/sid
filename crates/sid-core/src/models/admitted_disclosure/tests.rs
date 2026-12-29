// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

/// A value with its opening as evidence.
fn value(name: &str, value: &str) -> AdmittedValue {
    AdmittedValue {
        schema_version: "v1".into(),
        name: name.into(),
        value: Some(value.into()),
        verification: None,
        evidence: FieldEvidence {
            disclosed: Some(format!("opening of {name}").into_bytes()),
            ..FieldEvidence::default()
        },
    }
}

fn verification(verified_at: i64, valid_until: Option<i64>) -> AdmittedVerification {
    AdmittedVerification {
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at,
        valid_until,
    }
}

/// The email confirmed alone, without its address, with its confirmation
/// at its own place as evidence.
fn confirmed(verified_at: i64) -> AdmittedValue {
    AdmittedValue {
        schema_version: "v1".into(),
        name: "email".into(),
        value: None,
        verification: Some(verification(verified_at, None)),
        evidence: FieldEvidence {
            confirmed: Some(format!("confirmation at {verified_at}").into_bytes()),
            ..FieldEvidence::default()
        },
    }
}

// Parts of one revision join: a confirmation alone and the value it
// confirms, shown by different entries, make one verified value whatever
// their order, and a value without its verification takes nothing from it
// away. One revision has one confirmation event per field: another event
// contradicts it. A field without a value is kept only with its
// verification. Bug prevented: a verified address downgraded to a bare one
// by an entry asking for the value alone, two compatible entries of one
// revision refused, or a later event silently replacing the approved one.
#[test]
fn a_fields_proofs_in_one_revision_join() {
    let local_reference = ProfileId::generate();
    let address = value("email", "alice@sid.example.com");
    let verified = AdmittedValue {
        verification: Some(verification(100, None)),
        evidence: FieldEvidence {
            attested: Some(b"verification of the address".to_vec()),
            ..address.evidence.clone()
        },
        ..address.clone()
    };
    // What a field establishes, apart from the evidence it was proven with.
    let facts = |values: &[AdmittedValue]| -> Vec<AdmittedValue> {
        values
            .iter()
            .map(|v| AdmittedValue {
                evidence: FieldEvidence::default(),
                ..v.clone()
            })
            .collect()
    };
    for (first, then) in [
        (confirmed(100), address.clone()),
        (address.clone(), confirmed(100)),
        (verified.clone(), address.clone()),
        (confirmed(100), verified.clone()),
        (verified.clone(), confirmed(100)),
    ] {
        let part = kept(
            AdmittedDisclosure::merge(
                local_reference,
                None,
                presented(1, false, 7, vec![first.clone()]),
            )
            .unwrap(),
        );
        let joined = match AdmittedDisclosure::merge(
            local_reference,
            Some(&part),
            presented(1, false, 7, vec![then.clone()]),
        )
        .unwrap()
        {
            Merged::Replaced(joined) => joined,
            Merged::Kept => part,
        };
        assert_eq!(
            facts(&joined.values),
            facts(std::slice::from_ref(&verified))
        );
        // Each part's evidence stays in the slot of its own form: a
        // confirmation alone is never glued to the value as its verification.
        let evidence = &joined.values[0].evidence;
        let parts = [&first, &then];
        let had = |slot: fn(&FieldEvidence) -> &Option<Vec<u8>>| {
            parts.iter().find_map(|p| slot(&p.evidence).clone())
        };
        assert_eq!(evidence.disclosed, had(|e| &e.disclosed));
        assert_eq!(evidence.attested, had(|e| &e.attested));
        assert_eq!(evidence.confirmed, had(|e| &e.confirmed));
    }
    // Another address, or another confirmation event, for the confirmed
    // field contradicts it.
    let part = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(1, false, 7, vec![verified.clone()]),
        )
        .unwrap(),
    );
    for contradiction in [value("email", "mallory@sid.example.com"), confirmed(200)] {
        assert_eq!(
            AdmittedDisclosure::merge(
                local_reference,
                Some(&part),
                presented(1, false, 7, vec![contradiction])
            ),
            Err(MergeError::Contradicts)
        );
    }
    // A field with neither value nor verification, or one ending before it
    // was confirmed, is no snapshot.
    for unbounded in [
        AdmittedValue {
            value: None,
            ..address.clone()
        },
        AdmittedValue {
            verification: Some(verification(100, Some(100))),
            ..address
        },
    ] {
        assert!(matches!(
            AdmittedDisclosure::merge(
                local_reference,
                None,
                presented(1, true, 7, vec![unbounded])
            ),
            Err(MergeError::Bounds(_))
        ));
    }
    // A confirmation holds from its time until its end.
    let ending = verification(100, Some(200));
    assert!(!ending.holds_at(99) && ending.holds_at(100) && !ending.holds_at(200));
    assert!(verification(100, None).holds_at(i64::MAX));
}

fn presented(revision: u64, complete: bool, root: u8, values: Vec<AdmittedValue>) -> Presented {
    Presented {
        revision,
        complete,
        root: [root; 32],
        assurance: 0,
        values,
        decision: None,
        source: None,
        by_reference: false,
    }
}

// One Binding has one source organization, whose authority may be succeeded:
// the same revision under the successor adds nothing, a newer one is kept
// with it, and another organization or none contradicts what is kept. Bug
// prevented: an entry refused after the source renewed its authority, or a
// snapshot passing from one organization to another.
#[test]
fn a_succeeded_authority_is_the_same_source() {
    let local_reference = ProfileId::generate();
    let under = |organization: u128, certificate: u8, revision: u64| Presented {
        source: Some(SourceAuthority {
            organization: uuid::Uuid::from_u128(organization),
            certificate: [certificate; 32],
        }),
        ..presented(revision, true, 7, vec![value("email", "a@sid.example.com")])
    };
    let first = kept(AdmittedDisclosure::merge(local_reference, None, under(1, 1, 1)).unwrap());
    assert_eq!(
        AdmittedDisclosure::merge(local_reference, Some(&first), under(1, 2, 1)),
        Ok(Merged::Kept)
    );
    let newer = under(1, 2, 2);
    let source = newer.source;
    let next = kept(AdmittedDisclosure::merge(local_reference, Some(&first), newer).unwrap());
    assert_eq!(next.source, source);
    let unsourced = Presented {
        source: None,
        ..under(1, 1, 2)
    };
    for other in [under(2, 1, 2), unsourced] {
        assert_eq!(
            AdmittedDisclosure::merge(local_reference, Some(&first), other),
            Err(MergeError::Contradicts)
        );
    }
}

// An answer by reference joins only the kept revision it was offered for:
// with nothing kept it creates nothing, with that revision replaced it
// changes nothing and is refused, while the same answer delivered inline
// is kept as usual. Bug prevented: a reference admitted after its copy was
// lost, recreating a snapshot without its evidence, or a late reference
// rolling a replacement back.
#[test]
fn a_reference_joins_only_its_kept_revision() {
    let local_reference = ProfileId::generate();
    let email = value("email", "alice@sid.example.com");
    let by_reference = |revision: u64| Presented {
        by_reference: true,
        values: vec![AdmittedValue {
            evidence: FieldEvidence::default(),
            ..email.clone()
        }],
        ..presented(revision, true, 7, Vec::new())
    };
    assert_eq!(
        AdmittedDisclosure::merge(local_reference, None, by_reference(1)),
        Err(MergeError::ReferenceLost)
    );
    let r1 = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(1, true, 7, vec![email.clone()]),
        )
        .unwrap(),
    );
    // The reference to the kept revision changes nothing; its evidence
    // stays.
    assert_eq!(
        AdmittedDisclosure::merge(local_reference, Some(&r1), by_reference(1)),
        Ok(Merged::Kept)
    );
    let r2 = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&r1),
            presented(2, true, 8, vec![email.clone()]),
        )
        .unwrap(),
    );
    assert_eq!(
        AdmittedDisclosure::merge(local_reference, Some(&r2), by_reference(1)),
        Err(MergeError::ReferenceLost)
    );
    // The same revision and root, but the verified form lost: only the
    // address alone is kept. A reference to the verified address cannot
    // rebuild it.
    let verified = Presented {
        by_reference: true,
        values: vec![AdmittedValue {
            verification: Some(verification(100, None)),
            evidence: FieldEvidence::default(),
            ..email.clone()
        }],
        ..presented(1, false, 7, Vec::new())
    };
    let plain = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(1, true, 7, vec![email.clone()]),
        )
        .unwrap(),
    );
    assert_eq!(
        AdmittedDisclosure::merge(local_reference, Some(&plain), verified),
        Err(MergeError::ReferenceLost)
    );
}

fn kept(merged: Merged) -> AdmittedDisclosure {
    match merged {
        Merged::Replaced(kept) => kept,
        Merged::Kept => panic!("nothing was kept"),
    }
}

// The rules of what a recipient keeps, in the order a holder's entries can
// reach it: a first part, the rest of the same revision, a lost whole answer
// completed later, a newer part that keeps nothing of the older revision, a
// newer whole transfer that removes a field at the same root, and a late
// answer that undoes nothing. Bug prevented: a part read as a removal of
// what it does not show, an old answer rolling back a newer decision, or
// revisions mixed in one snapshot.
#[test]
fn a_kept_snapshot_follows_the_holders_decisions_only() {
    let local_reference = ProfileId::generate();
    let name = value("given_name", "Dmitry");
    let phone = value("phone_number", "+380501234567");

    // A first part of revision 1.
    let first = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(1, false, 7, vec![phone.clone()]),
        )
        .unwrap(),
    );
    assert_eq!(first.values, std::slice::from_ref(&phone));
    assert!(!first.complete);

    // The name of the same revision joins it; nothing is erased.
    let both = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&first),
            presented(1, false, 7, vec![name.clone()]),
        )
        .unwrap(),
    );
    assert_eq!(both.values, [name.clone(), phone.clone()]);
    // Showing the phone alone again changes nothing.
    assert_eq!(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&both),
            presented(1, false, 7, vec![phone.clone()])
        ),
        Ok(Merged::Kept)
    );
    // The whole revision, received after its part: complete now.
    let whole = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&both),
            presented(1, true, 7, vec![name.clone(), phone.clone()]),
        )
        .unwrap(),
    );
    assert!(whole.complete);
    assert_eq!(whole.values, [name.clone(), phone.clone()]);

    // The same revision at another root, or another value for a field.
    for contradiction in [
        presented(1, false, 8, vec![phone.clone()]),
        presented(1, false, 7, vec![value("phone_number", "+380507654321")]),
    ] {
        assert_eq!(
            AdmittedDisclosure::merge(local_reference, Some(&whole), contradiction),
            Err(MergeError::Contradicts)
        );
    }

    // A part of revision 2 keeps nothing of revision 1 and states nothing
    // about the name it does not show.
    let vasily = value("given_name", "Vasily");
    let newer = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&whole),
            presented(2, false, 9, vec![vasily.clone()]),
        )
        .unwrap(),
    );
    assert_eq!(newer.values, std::slice::from_ref(&vasily));
    assert!(!newer.complete);

    // A late answer of revision 1 undoes nothing.
    assert_eq!(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&newer),
            presented(1, true, 7, vec![name, phone.clone()])
        ),
        Ok(Merged::Kept)
    );

    // Revision 3, a whole transfer at the same root removing the phone.
    let removed = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&newer),
            presented(3, true, 9, vec![vasily.clone()]),
        )
        .unwrap(),
    );
    assert!(removed.complete);
    assert_eq!(removed.values, [vasily]);

    // A confirmed whole replacement with nothing shared.
    let empty = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&removed),
            presented(4, true, 9, Vec::new()),
        )
        .unwrap(),
    );
    assert!(empty.values.is_empty() && empty.complete);

    // Revision 0, and fields out of name order, are no snapshot.
    assert!(matches!(
        AdmittedDisclosure::merge(local_reference, None, presented(0, true, 7, Vec::new())),
        Err(MergeError::Bounds(_))
    ));
    let unordered = vec![value("phone_number", "1"), value("given_name", "2")];
    assert!(matches!(
        AdmittedDisclosure::merge(local_reference, None, presented(1, true, 7, unordered)),
        Err(MergeError::Bounds(_))
    ));
}

// A whole snapshot is the holder's whole decision for its revision: a part
// of the same revision showing a field the whole one lacks contradicts it
// and changes nothing, a part within it changes nothing, and another whole
// set of the same revision contradicts it. A part completed by its lost
// whole answer must carry every value the parts proved, and parts joined
// stay within what a snapshot keeps. Bug prevented: a whole snapshot of
// name only gaining a phone from a later part while still claiming to be
// whole, or two whole sets of one revision overwriting each other.
#[test]
fn a_whole_snapshot_is_not_changed_within_its_revision() {
    let local_reference = ProfileId::generate();
    let name = value("given_name", "Dmitry");
    let phone = value("phone_number", "+380501234567");
    let whole = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(1, true, 7, vec![name.clone()]),
        )
        .unwrap(),
    );

    // A part adding a field the whole snapshot lacks, or another whole set.
    for contradiction in [
        presented(1, false, 7, vec![phone.clone()]),
        presented(1, false, 7, vec![name.clone(), phone.clone()]),
        presented(1, true, 7, vec![name.clone(), phone.clone()]),
        presented(1, true, 7, Vec::new()),
    ] {
        assert_eq!(
            AdmittedDisclosure::merge(local_reference, Some(&whole), contradiction),
            Err(MergeError::Contradicts)
        );
    }
    // A part within it, or the same whole set again, changes nothing.
    for repeat in [
        presented(1, false, 7, vec![name.clone()]),
        presented(1, false, 7, Vec::new()),
        presented(1, true, 7, vec![name.clone()]),
    ] {
        assert_eq!(
            AdmittedDisclosure::merge(local_reference, Some(&whole), repeat),
            Ok(Merged::Kept)
        );
    }

    // A part, then a whole set of its revision lacking a value the part
    // proved: they contradict each other.
    let part = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(2, false, 8, vec![phone.clone()]),
        )
        .unwrap(),
    );
    assert_eq!(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&part),
            presented(2, true, 8, vec![name.clone()])
        ),
        Err(MergeError::Contradicts)
    );

    // Parts of one revision joined past the bound of one snapshot.
    let fields = |from: usize, to: usize| -> Vec<AdmittedValue> {
        (from..to)
            .map(|i| value(&format!("field_{i:03}"), "v"))
            .collect()
    };
    let half = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(3, false, 9, fields(0, MAX_VALUES)),
        )
        .unwrap(),
    );
    assert!(matches!(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&half),
            presented(3, false, 9, fields(MAX_VALUES, MAX_VALUES + 1))
        ),
        Err(MergeError::Bounds(_))
    ));
}

// A whole snapshot fixes what each field's evidence is for its revision: a
// part bringing an address the whole snapshot confirmed without it, or
// another confirmation event, contradicts it; a whole snapshot confirming
// the email alone contradicts a part of its revision that disclosed the
// address; a part within the whole snapshot changes nothing, and the lost
// whole answer covering its parts completes them. Bug prevented: a whole
// confirmation-only snapshot gaining an address from a late part, its event
// replaced by a later one, or a whole set dropping an address a part
// proved while claiming to be the revision's whole decision.
#[test]
fn a_whole_snapshot_fixes_each_fields_evidence() {
    let local_reference = ProfileId::generate();
    let address = value("email", "alice@sid.example.com");
    let verified = AdmittedValue {
        verification: Some(verification(100, None)),
        ..address.clone()
    };
    let whole_confirmation = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(1, true, 7, vec![confirmed(100)]),
        )
        .unwrap(),
    );
    for contradiction in [verified.clone(), address.clone(), confirmed(200)] {
        assert_eq!(
            AdmittedDisclosure::merge(
                local_reference,
                Some(&whole_confirmation),
                presented(1, false, 7, vec![contradiction])
            ),
            Err(MergeError::Contradicts)
        );
    }
    assert_eq!(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&whole_confirmation),
            presented(1, false, 7, vec![confirmed(100)])
        ),
        Ok(Merged::Kept)
    );

    // A part disclosing the address, then a whole set confirming the email
    // alone: the whole set does not hold what the part proved.
    let part = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(2, false, 8, vec![address.clone()]),
        )
        .unwrap(),
    );
    assert_eq!(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&part),
            presented(2, true, 8, vec![confirmed(100)])
        ),
        Err(MergeError::Contradicts)
    );
    // The lost whole answer holding the part completes it as stated.
    let completed = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&part),
            presented(2, true, 8, vec![verified.clone()]),
        )
        .unwrap(),
    );
    assert!(completed.complete);
    assert_eq!(completed.values, [verified]);
}

// The values are kept as one byte string and read back exactly; a string
// that is not whole values in bounds reads as none. Bug prevented: a value
// split or joined differently on reading, or a corrupt row read as values.
#[test]
fn the_values_bytes_read_back_exactly() {
    let snapshot = AdmittedDisclosure {
        local_reference: ProfileId::generate(),
        revision: 1,
        complete: true,
        root: [7; 32],
        assurance: 0,
        values: vec![
            confirmed(100),
            value("given_name", "Dmitry"),
            AdmittedValue {
                verification: Some(verification(-5, Some(1_771_063_200))),
                ..value("phone_number", "")
            },
        ],
        decisions: vec![
            decision(1, Some(&["email", "family_name"]), &["family_name"]),
            decision(2, None, &[]),
        ],
        source: None,
    };
    let bytes = snapshot.values_bytes();
    assert_eq!(
        AdmittedDisclosure::values_from_bytes(&bytes),
        Some(snapshot.values.clone())
    );
    assert_eq!(AdmittedDisclosure::values_from_bytes(&[]), Some(Vec::new()));
    assert_eq!(
        AdmittedDisclosure::values_from_bytes(&bytes[..bytes.len() - 1]),
        None
    );
    let decisions = snapshot.decisions_bytes();
    assert_eq!(
        AdmittedDisclosure::decisions_from_bytes(&decisions),
        Some(snapshot.decisions.clone())
    );
    assert_eq!(
        AdmittedDisclosure::decisions_from_bytes(&decisions[..decisions.len() - 1]),
        None
    );
}

/// Claims asked as values, by name.
fn values_asked(names: &[&str]) -> Vec<KeptClaim> {
    names
        .iter()
        .map(|name| KeptClaim {
            name: (*name).into(),
            attestation: false,
            requires_verification: false,
        })
        .collect()
}

/// The kept decision of the use `scope`: last whole for `whole_for`, when
/// given, answered with the address alone and refusing `declined`, all asked
/// as values.
fn decision(scope: u8, whole_for: Option<&[&str]>, declined: &[&str]) -> UseDecision {
    UseDecision {
        scope: [scope; 32],
        whole_for: whole_for.map(values_asked),
        answered: values_asked(&["email"]),
        declined: values_asked(declined),
    }
}

/// One delivery's request for the use `scope`, asking `asked` and
/// declining `declined`, all as values.
fn use_of(scope: u8, asked: &[&str], declined: &[&str]) -> PresentedUse {
    PresentedUse {
        scope: [scope; 32],
        asked: values_asked(asked),
        declined: values_asked(declined),
    }
}

// A decision belongs to the use it was delivered for and to its revision:
// a delivery for another use of the same revision keeps the first use's
// decision beside its own; a narrower repeat of the same use erases
// nothing it did not ask; asking a refused claim again and sharing it ends
// the refusal; a newer revision keeps none of the older decisions, even at
// the same root. Bug prevented: a refusal applied to another client of the
// same site, lost on a narrower entry, or inherited by a new revision.
#[test]
fn a_decision_stays_with_its_use_and_revision() {
    let local_reference = ProfileId::generate();
    let email = value("email", "alice@sid.example.com");
    let deliver = |revision: u64, complete: bool, delivered: PresentedUse| Presented {
        decision: Some(delivered),
        ..presented(revision, complete, 7, vec![email.clone()])
    };
    let first = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            deliver(
                1,
                true,
                use_of(1, &["email", "family_name"], &["family_name"]),
            ),
        )
        .unwrap(),
    );
    let second = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&first),
            deliver(1, false, use_of(2, &["email"], &[])),
        )
        .unwrap(),
    );
    assert_eq!(
        second.decisions,
        vec![
            decision(1, Some(&["email", "family_name"]), &["family_name"]),
            decision(2, None, &[])
        ]
    );
    assert_eq!(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&second),
            deliver(1, false, use_of(1, &["email"], &[])),
        ),
        Ok(Merged::Kept)
    );
    let shared = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&second),
            deliver(1, false, use_of(1, &["family_name"], &[])),
        )
        .unwrap(),
    );
    assert_eq!(
        shared.decisions,
        vec![
            decision(1, Some(&["email", "family_name"]), &[]),
            decision(2, None, &[])
        ]
    );
    let newer = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&shared),
            deliver(
                2,
                false,
                use_of(2, &["email", "given_name"], &["given_name"]),
            ),
        )
        .unwrap(),
    );
    assert_eq!(newer.decisions, vec![decision(2, None, &["given_name"])]);
}

// A use is answered only by what its own deliveries proved, in the form it
// asked: a claim it asked and got nothing for, or a value it asked verified
// and got bare, is no answer, and stays none when another use's delivery
// brings it; an answer accumulates over the parts of one revision and ends
// when the holder refuses it. Bug prevented: a field another application was
// shown counted as shown to this one.
#[test]
fn a_use_is_answered_only_by_its_own_deliveries() {
    let local_reference = ProfileId::generate();
    let asked = |name: &str, attestation: bool, requires_verification: bool| KeptClaim {
        name: name.into(),
        attestation,
        requires_verification,
    };
    let verified = AdmittedValue {
        verification: Some(verification(100, None)),
        ..value("email", "alice@sid.example.com")
    };
    let deliver = |scope: u8, claims: Vec<KeptClaim>, declined, values| Presented {
        decision: Some(PresentedUse {
            scope: [scope; 32],
            asked: claims,
            declined,
        }),
        ..presented(1, false, 7, values)
    };
    let answered = |snapshot: &AdmittedDisclosure| -> Vec<Vec<KeptClaim>> {
        let decisions = snapshot.decisions.iter();
        decisions.map(|d| d.answered.clone()).collect()
    };
    let join = |held: Option<&AdmittedDisclosure>, next| {
        kept(AdmittedDisclosure::merge(local_reference, held, next).unwrap())
    };

    // Asked for the value verified and for the phone, shown the bare value.
    let strict = vec![
        asked("email", false, true),
        asked("phone_number", false, false),
    ];
    let bare = vec![value("email", "alice@sid.example.com")];
    let first = join(None, deliver(1, strict.clone(), Vec::new(), bare));
    assert_eq!(answered(&first), [Vec::new()]);

    // Another use is shown both: its own answer, not the first one's.
    let both = vec![verified.clone(), value("phone_number", "+380501234567")];
    let second = join(Some(&first), deliver(2, strict.clone(), Vec::new(), both));
    assert_eq!(answered(&second), [Vec::new(), strict.clone()]);

    // The first use's own deliveries add up, each form apart.
    let confirmation = asked("email", true, false);
    let third = join(
        Some(&second),
        deliver(
            1,
            vec![confirmation.clone()],
            Vec::new(),
            vec![confirmed(100)],
        ),
    );
    let fourth = join(
        Some(&third),
        deliver(1, strict.clone(), Vec::new(), vec![verified]),
    );
    assert_eq!(
        answered(&fourth)[0],
        [asked("email", false, true), confirmation.clone()]
    );

    // Refused since: no longer answered in that form, the other one stays.
    let refused = vec![asked("email", false, true)];
    let fifth = join(
        Some(&fourth),
        deliver(1, refused.clone(), refused, Vec::new()),
    );
    assert_eq!(answered(&fifth)[0], [confirmation]);

    // Read back from its bytes, as a store does.
    assert_eq!(
        AdmittedDisclosure::decisions_from_bytes(&fourth.decisions_bytes()),
        Some(fourth.decisions)
    );
}

// The request a whole answer was delivered for is that one request, never
// a union of the requests the use asked in the revision. After a lost
// whole answer the use received the address alone as a part, then the
// address with its verification whole; the decision names the second
// request alone, so only that exact request receives it whole again, and
// in the other order too. The same holds read back from storage. Bug
// prevented: a whole answer recorded as the union of both forms of the
// email, which no single request (each name once) can ever match.
#[test]
fn a_whole_answer_names_one_request() {
    let local_reference = ProfileId::generate();
    let address = KeptClaim {
        name: "email".into(),
        attestation: false,
        requires_verification: false,
    };
    let verified = KeptClaim {
        requires_verification: true,
        ..address.clone()
    };
    let deliver = |complete: bool, asked: &KeptClaim| Presented {
        decision: Some(PresentedUse {
            scope: [1; 32],
            asked: vec![asked.clone()],
            declined: Vec::new(),
        }),
        ..presented(
            1,
            complete,
            7,
            vec![value("email", "alice@sid.example.com")],
        )
    };
    for (part, whole) in [(&address, &verified), (&verified, &address)] {
        let first =
            kept(AdmittedDisclosure::merge(local_reference, None, deliver(false, part)).unwrap());
        assert_eq!(first.decisions[0].whole_for, None);
        let completed = kept(
            AdmittedDisclosure::merge(local_reference, Some(&first), deliver(true, whole)).unwrap(),
        );
        assert_eq!(completed.decisions[0].whole_for, Some(vec![whole.clone()]));
        // Read back from its bytes, as a store does.
        let read = AdmittedDisclosure::decisions_from_bytes(&completed.decisions_bytes()).unwrap();
        assert_eq!(read, completed.decisions);
        // The part's request again changes nothing: the last whole request
        // stays.
        assert_eq!(
            AdmittedDisclosure::merge(local_reference, Some(&completed), deliver(false, part)),
            Ok(Merged::Kept)
        );
    }
}

// Kept evidence of the same facts survives a whole set completing kept
// parts when the whole set did not carry that form. Bug prevented: a lost
// whole answer delivered later dropping the confirmation a part had kept.
#[test]
fn a_whole_set_over_parts_keeps_their_evidence() {
    let local_reference = ProfileId::generate();
    let part = kept(
        AdmittedDisclosure::merge(
            local_reference,
            None,
            presented(1, false, 7, vec![confirmed(100)]),
        )
        .unwrap(),
    );
    // The whole set carries the verified value with its own evidence,
    // without the confirmation alone.
    let verified = AdmittedValue {
        verification: Some(verification(100, None)),
        evidence: FieldEvidence {
            attested: Some(b"verification of the address".to_vec()),
            ..value("email", "alice@sid.example.com").evidence
        },
        ..value("email", "alice@sid.example.com")
    };
    let whole = kept(
        AdmittedDisclosure::merge(
            local_reference,
            Some(&part),
            presented(1, true, 7, vec![verified.clone()]),
        )
        .unwrap(),
    );
    let evidence = &whole.values[0].evidence;
    assert_eq!(evidence.disclosed, verified.evidence.disclosed);
    assert_eq!(evidence.attested, verified.evidence.attested);
    assert_eq!(evidence.confirmed, confirmed(100).evidence.confirmed);
}
