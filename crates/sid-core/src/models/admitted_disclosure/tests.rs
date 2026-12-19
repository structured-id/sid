// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn value(name: &str, value: &str) -> AdmittedValue {
    AdmittedValue {
        schema_version: "v1".into(),
        name: name.into(),
        value: value.into(),
    }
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
        values: vec![value("given_name", "Dmitry"), value("phone_number", "")],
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
