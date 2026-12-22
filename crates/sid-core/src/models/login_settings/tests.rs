// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn settings(personal: bool, corporate: bool, sources: Vec<OrgId>) -> LoginSettings {
    LoginSettings {
        allow_personal_profiles: personal,
        allow_foreign_corporate_profiles: corporate,
        admitted_sources: AdmittedSources::try_from(sources).unwrap(),
        status_policy: crate::models::StatusPolicy::default(),
        revision: 1,
        source_names: SourceNames::default(),
        pending_comparison: None,
    }
}

// Every reason a site's settings wait for comparison is stored by a code
// that reads back as itself, and an unknown code names none. Bug prevented:
// a stored wait read back as another reason, or an unknown one read as
// agreed settings that the site would then state.
#[test]
fn pending_comparison_codes_read_back() {
    for reason in [ComparisonReason::Recovered, ComparisonReason::NotAccepted] {
        assert_eq!(ComparisonReason::from_code(reason.code()), Some(reason));
    }
    assert_eq!(ComparisonReason::from_code(0), None);
    assert_eq!(ComparisonReason::from_code(3), None);
}

fn accepted(revision: u64, personal: bool, sources: Vec<OrgId>) -> Option<AcceptedAdmission> {
    Some(AcceptedAdmission {
        revision,
        allow_personal_profiles: personal,
        allow_foreign_corporate_profiles: !sources.is_empty(),
        admitted_sources: AdmittedSources::try_from(sources).unwrap(),
    })
}

fn entry(mount: &str, accepted: Option<AcceptedAdmission>) -> EntryAdmission {
    EntryAdmission {
        mount: mount.into(),
        accepted,
    }
}

fn org(n: u128) -> OrgId {
    OrgId::from_uuid(uuid::Uuid::from_u128(
        0x0192_f3a4_0000_7000_8000_0000_0000_0000 | n,
    ))
    .unwrap()
}

// The confirmed revision is the platform's highest when every entry with a
// statement admits exactly what the settings admit, the next one when any
// differs, and 1 when the platform holds none. Bug prevented: a recovered
// site stating unchanged conditions at a bumped revision, or changed ones
// at a revision the platform already holds with other conditions.
#[test]
fn the_confirmed_revision_follows_the_platform_record() {
    let same = PlatformAdmissions::new(
        CERTIFICATE,
        vec![
            entry("https://b.example.com/", accepted(2, true, vec![org(1)])),
            entry("https://b.example.com/x", accepted(1, true, vec![org(1)])),
            entry("https://b.example.com/y", None),
        ],
    )
    .unwrap();
    assert_eq!(
        same.confirmed_revision(&settings(true, true, vec![org(1)])),
        2
    );
    assert_eq!(
        same.confirmed_revision(&settings(false, true, vec![org(1)])),
        3
    );
    assert_eq!(
        same.confirmed_revision(&settings(true, true, vec![org(2)])),
        3
    );
    let none =
        PlatformAdmissions::new(CERTIFICATE, vec![entry("https://b.example.com/", None)]).unwrap();
    assert_eq!(none.confirmed_revision(&settings(false, false, vec![])), 1);
}

// Saved switches and sources of a recovered site admit nobody until the
// administrator confirms them; settings the platform did not accept keep
// admitting what they name. Bug prevented: a recovered site reopening
// federated sign-in by an ordinary save before comparing it with what the
// platform holds, or a refused publication closing an open entry.
#[test]
fn a_recovered_site_admits_nobody_until_confirmed() {
    let waiting = |reason| LoginSettings {
        pending_comparison: Some(PendingComparison {
            reason,
            platform: None,
        }),
        ..settings(true, true, vec![org(1)])
    };
    let recovered = waiting(ComparisonReason::Recovered);
    assert!(!recovered.admission_open());
    assert!(!recovered.admits_federated_sign_in());
    assert!(!recovered.admits(Origin::Personal));
    assert!(!recovered.admits(Origin::Corporate(org(1))));
    assert!(!recovered.same_admission(&settings(true, true, vec![org(1)])));

    let not_accepted = waiting(ComparisonReason::NotAccepted);
    assert!(not_accepted.admits_federated_sign_in());
    assert!(not_accepted.admits(Origin::Personal));
    assert!(not_accepted.admits(Origin::Corporate(org(1))));
    assert!(!not_accepted.admits(Origin::Corporate(org(2))));
}

/// A site certificate a record is checked against.
const CERTIFICATE: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];

// A record names each entry once and at least one entry, reads back from
// its stored bytes as itself, stands only for the certificate it was
// checked against, and malformed bytes are refused. Bug prevented: a
// stored comparison read back with an entry lost, an accepted statement
// read as a confirmed absence, or a record kept for a replaced certificate
// taken as this one's.
#[test]
fn a_platform_record_is_complete_and_reads_back() {
    assert_eq!(
        PlatformAdmissions::new(CERTIFICATE, vec![]),
        Err(InvalidPlatformAdmissions::Empty)
    );
    assert_eq!(
        PlatformAdmissions::new(
            CERTIFICATE,
            vec![
                entry("https://b.example.com/", None),
                entry("https://b.example.com/", accepted(1, true, vec![])),
            ]
        ),
        Err(InvalidPlatformAdmissions::Repeated(
            "https://b.example.com/".into()
        ))
    );
    let record = PlatformAdmissions::new(
        CERTIFICATE,
        vec![
            entry("https://b.example.com/z", None),
            entry(
                "https://b.example.com/",
                accepted(7, false, vec![org(1), org(2)]),
            ),
        ],
    )
    .unwrap();
    assert_eq!(record.entries()[0].mount, "https://b.example.com/");
    assert!(record.is_for(Some(CERTIFICATE)));
    assert!(!record.is_for(Some(&[0x30, 0x00])));
    assert!(!record.is_for(None));
    let bytes = record.to_bytes();
    let read = PlatformAdmissions::from_bytes(&bytes).unwrap();
    assert_eq!(read, record);
    assert!(read.is_for(Some(CERTIFICATE)));
    assert!(PlatformAdmissions::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    let pending = PendingComparison {
        reason: ComparisonReason::Recovered,
        platform: Some(record),
    };
    let (code, platform) = PendingComparison::columns(Some(&pending));
    assert_eq!(
        PendingComparison::from_columns(code, platform.as_deref()),
        Ok(Some(pending))
    );
    assert_eq!(PendingComparison::from_columns(None, None), Ok(None));
    assert!(PendingComparison::from_columns(None, Some(&bytes)).is_err());
    assert!(PendingComparison::from_columns(Some(9), None).is_err());
}

// A name given sets it, an empty one clears it, a source given without a
// name or not given keeps its name, and a source no longer admitted loses
// it. Bug prevented: a list saved by a client that knows only OrgIds wiping
// the names, or a removed organization's name lingering.
#[test]
fn names_follow_the_admitted_sources() {
    let (a, b, c) = (OrgId::generate(), OrgId::generate(), OrgId::generate());
    let named =
        SourceNames::try_from(vec![(a, "Acme".to_owned()), (b, "Beta".to_owned())]).unwrap();
    let sources = AdmittedSources::try_from(vec![a, b, c]).unwrap();
    let after = named
        .after(
            &sources,
            &[
                (a, None),
                (b, Some(String::new())),
                (c, Some("Gamma".to_owned())),
            ],
        )
        .unwrap();
    assert_eq!(after.get(a), Some("Acme"));
    assert_eq!(after.get(b), None);
    assert_eq!(after.get(c), Some("Gamma"));

    let only_c = AdmittedSources::try_from(vec![c]).unwrap();
    let after = after.after(&only_c, &[]).unwrap();
    assert_eq!(after.get(a), None);
    assert_eq!(after.get(c), Some("Gamma"));

    let long = "x".repeat(MAX_SOURCE_NAME_CHARS + 1);
    assert_eq!(
        named.after(&sources, &[(c, Some(long))]),
        Err(InvalidSourceName::Name)
    );
    assert_eq!(
        named.after(&sources, &[(c, Some("a\nb".to_owned()))]),
        Err(InvalidSourceName::Name)
    );
}

// The stored form reads back as written, and bytes that are not names are
// refused. Bug prevented: names lost or misattributed across a restart.
#[test]
fn names_round_trip_their_stored_form() {
    let (a, b) = (OrgId::generate(), OrgId::generate());
    let named =
        SourceNames::try_from(vec![(b, "Бета".to_owned()), (a, "Acme".to_owned())]).unwrap();
    assert_eq!(SourceNames::from_bytes(&named.to_bytes()).unwrap(), named);
    assert_eq!(
        SourceNames::from_bytes(&[]).unwrap(),
        SourceNames::default()
    );
    let mut truncated = named.to_bytes();
    truncated.pop();
    assert_eq!(
        SourceNames::from_bytes(&truncated),
        Err(InvalidSourceName::Malformed)
    );
}

// Two settings differing only by names admit alike; any admission field or
// the revision makes them differ. Bug prevented: a rename advancing the
// admission revision, or an admission change taken for a rename.
#[test]
fn a_rename_is_the_same_admission() {
    let a = OrgId::generate();
    let plain = settings(false, true, vec![a]);
    let renamed = LoginSettings {
        source_names: SourceNames::try_from(vec![(a, "Acme".to_owned())]).unwrap(),
        ..plain.clone()
    };
    assert!(plain.same_admission(&renamed));
    assert_ne!(plain, renamed);
    assert!(!plain.same_admission(&settings(true, true, vec![a])));
    assert!(!plain.same_admission(&LoginSettings {
        revision: 2,
        ..plain.clone()
    }));
}

// Nothing is admitted until an administrator turns an admission on, and
// incoming federated sign-in is the OR of the two, with no third value.
// Bug prevented: a fresh installation admitting external identities, or
// one admission implying the other.
#[test]
fn federated_sign_in_is_the_or_of_two_independent_admissions() {
    let unset = LoginSettings::default();
    assert!(!unset.allow_personal_profiles && !unset.allow_foreign_corporate_profiles);
    assert!(unset.admitted_sources.as_slice().is_empty());
    assert_eq!(unset.revision, 0);
    for (personal, corporate) in [(false, false), (true, false), (false, true), (true, true)] {
        assert_eq!(
            settings(personal, corporate, Vec::new()).admits_federated_sign_in(),
            personal || corporate
        );
    }
}

// A write narrows admission by exactly the origins the earlier settings
// admitted and the new ones do not: one source removed, the Corporate kind
// switched off, Personal switched off; a widening or an unchanged origin
// withdraws nothing, nor does a first write. Bug prevented: sessions of a
// still-admitted origin ended, or a withdrawn source's sessions kept.
#[test]
fn a_write_withdraws_only_the_origins_it_stops_admitting() {
    let (a, b) = (OrgId::generate(), OrgId::generate());
    let both = settings(true, true, vec![a, b]);
    assert_eq!(
        LoginSettings::withdrawn_by(Some(&both), &settings(true, true, vec![b])),
        vec![Origin::Corporate(a)]
    );
    let mut withdrawn =
        LoginSettings::withdrawn_by(Some(&both), &settings(true, false, vec![a, b]));
    withdrawn.sort_by_key(|o| match o {
        Origin::Corporate(org) => Some(*org),
        Origin::Personal => None,
    });
    let mut expected = vec![Origin::Corporate(a), Origin::Corporate(b)];
    expected.sort_by_key(|o| match o {
        Origin::Corporate(org) => Some(*org),
        Origin::Personal => None,
    });
    assert_eq!(withdrawn, expected);
    assert_eq!(
        LoginSettings::withdrawn_by(Some(&both), &settings(false, true, vec![a, b])),
        vec![Origin::Personal]
    );
    assert!(LoginSettings::withdrawn_by(Some(&settings(false, true, vec![a])), &both).is_empty());
    assert!(LoginSettings::withdrawn_by(Some(&both), &both).is_empty());
    assert!(LoginSettings::withdrawn_by(None, &settings(false, false, Vec::new())).is_empty());
}

// A Corporate Profile of another organization is admitted only when the kind
// is on and its organization is named. Bug prevented: the kind switch alone
// admitting every organization, or a named organization admitted with the
// kind off; the Personal switch deciding either way.
#[test]
fn a_corporate_profile_is_admitted_from_a_named_organization_only() {
    let (admitted, other) = (OrgId::generate(), OrgId::generate());
    for personal in [false, true] {
        let named = settings(personal, true, vec![admitted]);
        assert!(named.admits_corporate_of(admitted));
        assert!(!named.admits_corporate_of(other));
        // The kind is on and nobody is named: nobody is admitted.
        assert!(!settings(personal, true, Vec::new()).admits_corporate_of(admitted));
        // Named, with the kind off.
        assert!(!settings(personal, false, vec![admitted]).admits_corporate_of(admitted));
    }
}

// The origin is decided by the organization the accepted passport names and
// by nothing else, and each kind is admitted by its own setting. Bug
// prevented: the recipient's own Corporate Profile treated as an outside
// one (and refused by a closed switch), a Corporate Profile admitted by the
// Personal switch, or a Personal Profile admitted because an organization
// is named.
#[test]
fn an_origin_is_admitted_by_its_own_setting_only() {
    let (recipient, admitted, other) = (OrgId::generate(), OrgId::generate(), OrgId::generate());
    assert_eq!(Origin::of(None, recipient), Some(Origin::Personal));
    assert_eq!(Origin::of(Some(recipient), recipient), None);
    assert_eq!(
        Origin::of(Some(admitted), recipient),
        Some(Origin::Corporate(admitted))
    );

    let personal_only = settings(true, false, vec![admitted]);
    assert!(personal_only.admits(Origin::Personal));
    assert!(!personal_only.admits(Origin::Corporate(admitted)));

    let corporate_only = settings(false, true, vec![admitted]);
    assert!(!corporate_only.admits(Origin::Personal));
    assert!(corporate_only.admits(Origin::Corporate(admitted)));
    assert!(!corporate_only.admits(Origin::Corporate(other)));

    let nobody_named = settings(true, true, Vec::new());
    assert!(nobody_named.admits(Origin::Personal));
    assert!(!nobody_named.admits(Origin::Corporate(admitted)));
}

// The set has one form whatever order and repeats it was given in, so two
// equal sets compare and encode alike. Bug prevented: a compare-and-replace
// or a signed copy that differs by the order an administrator typed.
#[test]
fn the_set_is_sorted_and_counts_a_repeat_once() {
    let (a, b) = (OrgId::generate(), OrgId::generate());
    let one = AdmittedSources::try_from(vec![b, a, b]).unwrap();
    let other = AdmittedSources::try_from(vec![a, b]).unwrap();
    assert_eq!(one, other);
    assert_eq!(one.as_slice().len(), 2);
    assert!(one.as_slice().is_sorted());
    assert_eq!(AdmittedSources::from_bytes(&one.to_bytes()).unwrap(), one);
    assert_eq!(one.to_bytes().len(), 32);
}

// Bug prevented: an unbounded settings record, or stored bytes read as ids
// they are not.
#[test]
fn the_set_is_bounded_and_its_stored_form_is_checked() {
    let many: Vec<OrgId> = (0..=MAX_ADMITTED_SOURCES)
        .map(|_| OrgId::generate())
        .collect();
    assert_eq!(AdmittedSources::try_from(many), Err(TooManySources));
    assert_eq!(
        AdmittedSources::from_bytes(&[0u8; 17]),
        Err(MalformedSources)
    );
    // Sixteen zero bytes are the nil UUID, which is no organization id.
    assert_eq!(
        AdmittedSources::from_bytes(&[0u8; 16]),
        Err(MalformedSources)
    );
    assert_eq!(
        AdmittedSources::from_bytes(&[]).unwrap(),
        AdmittedSources::default()
    );
}
