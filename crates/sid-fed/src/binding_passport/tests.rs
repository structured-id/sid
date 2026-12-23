// SPDX-License-Identifier: AGPL-3.0-only
//! The passport format over fixed certificates of the development
//! platform's generator: a Personal and a Corporate passport, and one per
//! wrong purpose, extension or subject.

use super::*;
use crate::test_support::{BINDINGS, ORGANIZATIONS, fixture};

const PROFILE: PassportProfile = DEVELOPMENT_PASSPORT;

fn stated(source_org: Option<uuid::Uuid>) -> Passport {
    Passport {
        binding_id: BINDINGS[0],
        source_org,
        merkle_root: [7; 32],
        assurance_level: AssuranceLevel::Loa2,
    }
}

/// The fixed passport format certificate `name`.
fn certified(name: &str) -> Certificate {
    use der::Decode;
    Certificate::from_der(&fixture(&format!("binding_passport/{name}"))).unwrap()
}

/// The short name the fixtures give an extension of the profile.
fn label(oid: ObjectIdentifier) -> &'static str {
    match oid {
        o if o == PROFILE.merkle_root => "root",
        _ => "assurance",
    }
}

// What is written is what is read: a Personal passport names no source
// organization, a Corporate one names it in its subject, and both keep their
// BindingId, root and assurance. Bug prevented: a
// reader and a writer of the format drifting apart, or the source
// organization of a Corporate passport being lost or invented.
#[test]
fn a_passport_reads_back_as_stated() {
    let source = ORGANIZATIONS[0];
    for (fixture, passport) in [
        ("personal", stated(None)),
        ("corporate", stated(Some(source))),
    ] {
        let read = Passport::read(&PROFILE, &certified(fixture)).unwrap();
        assert_eq!(read, passport);
    }
    assert_eq!(
        stated(Some(source)).subject().unwrap().to_string(),
        format!(
            "CN={},OU=Pairwise Binding,O={source}",
            stated(None).binding_id
        )
    );
}

// A certificate is a passport only when its extended key usage names the
// passport purpose. Bug prevented: any certificate of the same authority
// (a TLS one, an authority's own) taken as somebody's passport.
#[test]
fn only_a_certificate_certified_as_a_passport_is_one() {
    for fixture in ["without-purpose", "other-purpose"] {
        assert_eq!(
            Passport::read(&PROFILE, &certified(fixture)),
            Err(PassportError::NotPassport),
            "{fixture}"
        );
    }
}

// Each of the two extensions is required once, non-critical, in its exact
// encoding: a missing, repeated, critical or wrongly sized one refuses the
// passport and names the extension. Bug prevented: a root of 31 octets read
// as some value, a second root extension ignored.
#[test]
fn each_extension_is_required_once_in_its_encoding() {
    let refused = |fixture: String| Passport::read(&PROFILE, &certified(&fixture)).unwrap_err();
    for oid in [PROFILE.merkle_root, PROFILE.assurance_level] {
        let part = label(oid);
        assert_eq!(
            refused(format!("missing-{part}")),
            PassportError::Missing(oid)
        );
        assert_eq!(
            refused(format!("duplicate-{part}")),
            PassportError::Duplicate(oid)
        );
        assert_eq!(
            refused(format!("critical-{part}")),
            PassportError::Critical(oid)
        );
        // A root of 31 octets, an assurance that is no level.
        assert_eq!(
            refused(format!("malformed-{part}")),
            PassportError::Malformed(oid)
        );
    }
}

// One BindingId has exactly one subject: `CN=<id>,OU=Pairwise Binding`,
// then `O=<org>` for a Corporate Binding, in that spelling only. Bug
// prevented: a second certificate for the same Binding under a differently
// spelled name, or an organization read from a name that is not the form.
// The fixtures `subject-0` to `subject-7` carry, in order: the identifier
// alone, another unit, the identifier without hyphens, in upper case, no
// identifier, an organization that is none, a country after the unit, and
// the unit before the identifier.
#[test]
fn only_the_canonical_subject_is_a_binding() {
    for index in 0..8 {
        assert_eq!(
            Passport::read(&PROFILE, &certified(&format!("subject-{index}"))),
            Err(PassportError::Subject),
            "subject {index}"
        );
    }
}

// Production has no allocation, and a profile other than the development
// one refuses a certificate carrying development identifiers, in an
// extension or in its key usage. Bug prevented: a development passport
// accepted by an installation that is not a development one.
#[test]
fn a_development_passport_stays_in_development() {
    assert_eq!(
        PassportProfile::of(ContextAllocation::Development),
        Ok(DEVELOPMENT_PASSPORT)
    );
    assert_eq!(
        PassportProfile::of(ContextAllocation::Production),
        Err(PassportError::NoAllocation)
    );
    let oid = |last: u32| ObjectIdentifier::new_unwrap(&format!("1.3.6.1.4.1.99999.2.{last}"));
    let registered = PassportProfile {
        key_usage: oid(1),
        merkle_root: oid(3),
        assurance_level: oid(5),
        retired: &[],
    };
    assert_eq!(
        Passport::read(&registered, &certified("personal")),
        Err(PassportError::DevelopmentPassport)
    );
    // Its own identifiers with the development key usage beside them.
    assert_eq!(
        Passport::read(&registered, &certified("mixed-allocation")),
        Err(PassportError::DevelopmentPassport)
    );
}

// The former recipient and installation extensions are retired: a passport
// carrying either, with any value, is outside the profile and is refused
// naming it, while an unrelated extension beside the two is not read. Bug
// prevented: a passport of a previous format still accepted, or its
// recipient or installation value read and trusted.
#[test]
fn a_passport_with_a_retired_extension_is_outside_the_profile() {
    let recipient = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2.2");
    let installation = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2.4");
    assert_eq!(PROFILE.retired, &[recipient, installation]);
    for (fixture, retired) in [
        ("retired-recipient", recipient),
        ("retired-instance", installation),
    ] {
        assert_eq!(
            Passport::read(&PROFILE, &certified(fixture)),
            Err(PassportError::Retired(retired)),
            "{fixture}"
        );
    }
    assert_eq!(
        Passport::read(&PROFILE, &certified("unrelated-extension")),
        Ok(stated(None))
    );
}
