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
        recipient_org: ORGANIZATIONS[1],
        merkle_root: [7; 32],
        instance_id: "instance.sid.example.com".into(),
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
        o if o == PROFILE.recipient_org => "recipient",
        o if o == PROFILE.merkle_root => "root",
        o if o == PROFILE.instance_id => "instance",
        _ => "assurance",
    }
}

// What is written is what is read: a Personal passport names no source
// organization, a Corporate one names it in its subject, and both keep their
// BindingId, recipient, root, instance and assurance. Bug prevented: a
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

// Each of the four extensions is required once, non-critical, in its exact
// encoding: a missing, repeated, critical or wrongly sized one refuses the
// passport and names the extension. Bug prevented: a recipient of 15 octets
// or a root of 31 read as some value, a second recipient extension ignored.
#[test]
fn each_extension_is_required_once_in_its_encoding() {
    let refused = |fixture: String| Passport::read(&PROFILE, &certified(&fixture)).unwrap_err();
    for oid in [
        PROFILE.recipient_org,
        PROFILE.merkle_root,
        PROFILE.instance_id,
        PROFILE.assurance_level,
    ] {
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
        // A recipient of 15 octets, a root of 31, an empty instance, an
        // assurance that is no level.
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
// extension or in its key usage. An empty instance is not written. Bug
// prevented: a development passport accepted by an installation that is not
// a development one.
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
        recipient_org: oid(2),
        merkle_root: oid(3),
        instance_id: oid(4),
        assurance_level: oid(5),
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
    let unnamed = Passport {
        instance_id: String::new(),
        ..stated(None)
    };
    assert_eq!(unnamed.extensions(&PROFILE), Err(PassportError::InstanceId));
}
