// SPDX-License-Identifier: AGPL-3.0-only
//! Whether holding a set changes what a store holds: a set that changes
//! nothing is held without a write, anything else is a change.

use super::*;

const ISSUED: i64 = 1_800_000_000;

fn ca(generation: u32, state: PlatformCaState, overlap_end: Option<i64>) -> PlatformCa {
    PlatformCa {
        generation,
        certificate: vec![generation as u8; 32],
        state,
        overlap_end,
    }
}

fn set(revision: u64, generations: Vec<PlatformCa>) -> PlatformCaSet {
    PlatformCaSet {
        revision,
        generations,
        issued_at: ISSUED,
        next_update: ISSUED + 3600,
    }
}

/// What a store holds after holding `set` on an empty store.
fn held_after(set: &PlatformCaSet) -> (Option<HeldSet>, Vec<Option<HeldGeneration>>) {
    (
        Some(HeldSet {
            revision: set.revision,
            issued_at: set.issued_at,
            next_update: set.next_update,
        }),
        set.generations
            .iter()
            .map(|ca| {
                Some(HeldGeneration {
                    generation: ca.generation,
                    certificate: ca.certificate.clone(),
                    state: ca.state,
                    overlap_end: ca.overlap_end,
                    listed_in: set.revision,
                })
            })
            .collect(),
    )
}

fn published() -> PlatformCaSet {
    set(
        3,
        vec![
            ca(2, PlatformCaState::Active, None),
            ca(1, PlatformCaState::VerificationOnly, Some(ISSUED + 600)),
        ],
    )
}

/// The revision orders two sets first and the signing time only within one
/// revision; the held set itself is not older. Bug prevented: a set signed
/// before the held one of the same revision replacing it, or a new revision
/// refused because its publisher's clock was behind.
#[test]
fn a_set_is_older_by_revision_then_by_signing_time() {
    let held = HeldSet {
        revision: 3,
        issued_at: ISSUED,
        next_update: ISSUED + 3600,
    };
    for (revision, issued_at, older) in [
        (3, ISSUED, false),
        (3, ISSUED + 1, false),
        (3, ISSUED - 1, true),
        (2, ISSUED + 1, true),
        (4, ISSUED - 1, false),
    ] {
        let set = PlatformCaSet {
            issued_at,
            ..set(revision, Vec::new())
        };
        assert_eq!(set.is_older_than(&held), older, "{revision} at {issued_at}");
    }
}

/// The held set itself changes nothing. Bug prevented: a restart with the
/// set the build carries counted as a change and refused under maintenance.
#[test]
fn the_held_set_changes_nothing() {
    let set = published();
    let (held, generations) = held_after(&set);
    assert!(set.changes_nothing(held, &generations));
}

/// A generation already narrowed past what the set says keeps its state and
/// overlap end, so listing it again changes nothing.
#[test]
fn a_generation_held_narrower_changes_nothing() {
    let set = published();
    let (held, mut generations) = held_after(&set);
    let narrowed = generations[1].as_mut().unwrap();
    narrowed.state = PlatformCaState::Withdrawn;
    narrowed.overlap_end = None;
    assert!(set.changes_nothing(held, &generations));
}

/// Nothing held, another revision or another freshness of the set is a
/// change. Bug prevented: a newer statement treated as already held and its
/// refresh time never recorded.
#[test]
fn another_set_row_is_a_change() {
    let set = published();
    let (_, generations) = held_after(&set);
    assert!(!set.changes_nothing(None, &generations));
    for held in [
        HeldSet {
            revision: 2,
            issued_at: ISSUED,
            next_update: ISSUED + 3600,
        },
        HeldSet {
            revision: 3,
            issued_at: ISSUED - 1,
            next_update: ISSUED + 3600,
        },
        HeldSet {
            revision: 3,
            issued_at: ISSUED,
            next_update: ISSUED + 7200,
        },
    ] {
        assert!(!set.changes_nothing(Some(held), &generations), "{held:?}");
    }
}

/// A generation not held, held wider, with another overlap end at the same
/// state, last listed by another revision or with another certificate is a
/// change; the last is left to the store to refuse as a conflict.
#[test]
fn a_generation_the_set_would_change_is_a_change() {
    let set = published();
    let (held, generations) = held_after(&set);
    let changed: [fn(&mut HeldGeneration); 4] = [
        |g| g.state = PlatformCaState::Active,
        |g| g.overlap_end = Some(ISSUED + 1),
        |g| g.listed_in = 2,
        |g| g.certificate = vec![9; 32],
    ];
    for change in changed {
        let mut generations = generations.clone();
        change(generations[1].as_mut().unwrap());
        assert!(!set.changes_nothing(held, &generations));
    }
    let mut absent = generations.clone();
    absent[0] = None;
    assert!(!set.changes_nothing(held, &absent));
    assert!(!set.changes_nothing(held, &generations[..1]));
}
