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
    }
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
}
