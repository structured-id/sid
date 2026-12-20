// SPDX-License-Identifier: AGPL-3.0-only
//! Path acceptance over fixed certificates of the development platform:
//! the shared ones and the ones each wrong in one stated way, written by the
//! platform's generator. Fixtures with a short validity window start at
//! [`FROM`] and are evaluated at fixed instants inside or past it.

use std::time::{Duration, SystemTime};

use uuid::Uuid;

use super::*;
use crate::binding_passport::{AssuranceLevel, DEVELOPMENT_PASSPORT};
use crate::purpose::DEVELOPMENT_PURPOSES;
use crate::test_support::{BINDINGS, ORGANIZATIONS, fixture};

/// 2026-01-01T00:00:00Z: where every fixture's validity starts.
const FROM: u64 = 1_767_225_600;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

fn source() -> Uuid {
    ORGANIZATIONS[0]
}

fn recipient() -> Uuid {
    ORGANIZATIONS[1]
}

/// The path test fixture `name`.
fn path(name: &str) -> Vec<u8> {
    fixture(&format!("passport_path/{name}"))
}

fn root() -> Vec<u8> {
    fixture("platform/root")
}

/// The platform intermediate: path length 1, current.
fn intermediate() -> Vec<u8> {
    fixture("platform/intermediate")
}

/// The authority of `organization`, scoped exactly to it.
fn organization_ca(organization: Uuid) -> Vec<u8> {
    crate::test_support::organization_ca(organization)
}

fn stated(source_org: Option<Uuid>) -> Passport {
    Passport {
        binding_id: BINDINGS[0],
        source_org,
        recipient_org: recipient(),
        merkle_root: [7; 32],
        instance_id: "instance.sid.example.com".into(),
        assurance_level: AssuranceLevel::Loa2,
    }
}

/// A current Corporate passport of the source organization, under its
/// authority.
fn corporate() -> Vec<u8> {
    crate::test_support::corporate(source(), BINDINGS[0], recipient()).certificate
}

fn owned(certificates: &[&[u8]]) -> Vec<Vec<u8>> {
    certificates.iter().map(|der| der.to_vec()).collect()
}

fn accept(
    certificate: &[u8],
    chain: &[&[u8]],
    anchors: &[&[u8]],
    at: SystemTime,
) -> Result<AcceptedPassport, PathError> {
    accept_passport(
        &Classical,
        &DEVELOPMENT_PASSPORT,
        &DEVELOPMENT_PURPOSES,
        Trust::Platform,
        certificate,
        &owned(chain),
        &owned(anchors),
        recipient(),
        at,
    )
}

/// Accept `certificate` at the organization `organization`'s own installed
/// authorities `own`, as that organization's installation does.
fn accept_own(
    certificate: &[u8],
    chain: &[&[u8]],
    own: &[&[u8]],
    organization: uuid::Uuid,
) -> Result<AcceptedPassport, PathError> {
    accept_passport(
        &Classical,
        &DEVELOPMENT_PASSPORT,
        &DEVELOPMENT_PURPOSES,
        Trust::OwnOrganization(organization),
        certificate,
        &owned(chain),
        &owned(own),
        recipient(),
        SystemTime::now(),
    )
}

// An organization accepts a passport it issued from its own installed
// authority: the path ends there, and the platform intermediate above is
// neither presented nor an anchor. Its own authority anchors nothing else:
// not another organization's passport, not a platform-issued one, and an
// authority that is not an organization's, or not scoped to it, is no such
// trust point. Bug prevented: an installation cut off from its platform
// unable to sign its own people in, or a local trust point accepting what
// its organization did not issue.
#[test]
fn an_organization_accepts_its_own_passport_from_its_own_authority() {
    let authority = organization_ca(source());
    let passport = corporate();
    // The issuer presented with the passport is the anchor itself.
    for chain in [&[authority.as_slice()][..], &[][..]] {
        let accepted = accept_own(&passport, chain, &[&authority], source()).unwrap();
        assert_eq!(accepted.passport.source_org, Some(source()));
        assert!(accepted.path.issuers.is_empty());
        assert_eq!(accepted.path.anchor, authority);
    }
    // Claimed for another organization than the authority's.
    let other = ORGANIZATIONS[2];
    assert!(matches!(
        accept_own(&passport, &[&authority], &[&authority], other),
        Err(PathError::Purpose(_))
    ));
    // A platform intermediate is not an organization's own authority.
    let platform = intermediate();
    assert!(matches!(
        accept_own(&passport, &[&authority], &[&platform], source()),
        Err(PathError::Purpose(_))
    ));
}

fn not_after_of(der: &[u8]) -> SystemTime {
    use der::Decode;
    x509_cert::Certificate::from_der(der)
        .unwrap()
        .tbs_certificate()
        .validity()
        .not_after
        .to_system_time()
}

// A Corporate passport under its organization's scoped authority is accepted
// over the complete path to the platform intermediate, whatever the holder
// presents above it, and reads back to what was issued. The acceptance holds
// until the first end of validity on the path and not past it. Bug
// prevented: a recipient that reads a certificate without following its
// signatures, or reuses the result after a certificate it rests on ended.
#[test]
fn a_corporate_passport_is_accepted_to_its_platform_intermediate() {
    let anchor = intermediate();
    let authority = organization_ca(source());
    let passport = path("corporate-hour");
    let inside = at(FROM + 60);

    let root = root();
    let chains: [&[&[u8]]; 3] = [
        &[&authority],
        &[&authority, &anchor],
        &[&authority, &anchor, &root],
    ];
    for chain in chains {
        let accepted = accept(&passport, chain, &[&anchor], inside).unwrap();
        assert_eq!(accepted.passport, stated(Some(source())));
        assert_eq!(accepted.issued(), Issued::CorporatePassport);
        assert_eq!(accepted.path.anchor, anchor);
        assert_eq!(accepted.path.issuers, vec![authority.clone()]);
        assert_eq!(accepted.until, not_after_of(&passport));
        assert!(accepted.until < not_after_of(&anchor));
    }
}

// The trust point is what the caller installs, and it is a platform
// intermediate. Bug prevented: a path that ends at whatever certificate the
// holder brought, or at an organization's own authority.
#[test]
fn the_trust_point_is_what_the_caller_installs() {
    let anchor = intermediate();
    let authority = organization_ca(source());
    let passport = corporate();
    let now = SystemTime::now();

    assert_eq!(
        accept(&passport, &[&authority], &[], now),
        Err(PathError::NoAnchor)
    );
    // The organization's authority as the anchor: the signatures hold, and
    // it is not a platform intermediate.
    assert!(matches!(
        accept(&passport, &[], &[&authority], now),
        Err(PathError::Purpose(_))
    ));
    // Another intermediate, of another key, under the same name.
    let other = path("intermediate-stranger");
    assert!(matches!(
        accept(&passport, &[&authority], &[&other], now),
        Err(PathError::Rejected(_))
    ));
    // One admitted anchor among several is enough.
    assert!(accept(&passport, &[&authority], &[&other, &anchor], now).is_ok());
}

// Only an organization's authority issues Corporate passports and only the
// platform intermediate Personal ones. Bug prevented: an authority with
// genuine signatures issuing what it has no business issuing.
#[test]
fn each_passport_has_its_issuer_role() {
    let anchor = intermediate();
    let now = SystemTime::now();

    // A Personal passport the intermediate issued.
    let personal = crate::test_support::personal(BINDINGS[0], recipient()).certificate;
    let accepted = accept(&personal, &[], &[&anchor], now).unwrap();
    assert_eq!(accepted.issued(), Issued::PersonalPassport);
    assert!(accepted.path.issuers.is_empty());

    // A Corporate passport the intermediate issued directly.
    let direct = path("corporate-by-intermediate");
    assert!(matches!(
        accept(&direct, &[], &[&anchor], now),
        Err(PathError::Purpose(_))
    ));

    // A Corporate passport under an authority naming no organization purpose.
    let authority = path("authority-unmarked");
    assert!(matches!(
        accept(&corporate(), &[&authority], &[&anchor], now),
        Err(PathError::Purpose(_))
    ));

    // A Personal passport under an organization's authority: it names no
    // source organization, so it is outside that authority's names.
    let authority = organization_ca(source());
    let under_organization = path("personal-by-organization");
    assert!(accept(&under_organization, &[&authority], &[&anchor], now).is_err());
}

// A platform intermediate used as the trust point keeps its own validity.
// Bug prevented: an expired intermediate anchoring passports, since RFC 5280
// path processing does not apply an anchor's validity.
#[test]
fn an_expired_trust_point_anchors_nothing() {
    let anchor = path("intermediate-day");
    let authority = path("authority-ten-days");
    let passport = path("corporate-ten-days");

    assert!(accept(&passport, &[&authority], &[&anchor], at(FROM + HOUR)).is_ok());
    assert_eq!(
        accept(&passport, &[&authority], &[&anchor], at(FROM + 2 * DAY)),
        Err(PathError::Anchor("not valid at that time"))
    );
}

// The recipient extension scopes where the passport may be used. Bug
// prevented: a passport issued for one organization presented to another.
#[test]
fn another_recipient_refuses_the_passport() {
    let refused = accept_passport(
        &Classical,
        &DEVELOPMENT_PASSPORT,
        &DEVELOPMENT_PURPOSES,
        Trust::Platform,
        &corporate(),
        &[organization_ca(source())],
        &[intermediate()],
        source(),
        SystemTime::now(),
    );
    assert_eq!(refused, Err(PathError::Recipient));
}

// A passport signed by a key that is not its issuer's, or past its validity,
// does not validate. Bug prevented: a certificate naming the right issuer
// accepted without that issuer's signature.
#[test]
fn a_forged_or_expired_passport_is_refused() {
    let anchor = intermediate();
    let authority = organization_ca(source());

    let forged = path("corporate-forged");
    assert!(matches!(
        accept(&forged, &[&authority], &[&anchor], SystemTime::now()),
        Err(PathError::Rejected(_))
    ));

    let short = path("corporate-hour");
    assert!(accept(&short, &[&authority], &[&anchor], at(FROM + 60)).is_ok());
    assert!(matches!(
        accept(&short, &[&authority], &[&anchor], at(FROM + 2 * HOUR)),
        Err(PathError::Rejected(_))
    ));
}

// An organization's authority carries its organization's exact scope. Bug
// prevented: an authority with no name constraint, or another
// organization's, issuing a passport in the source organization's name;
// path processing applies a constraint it finds and does not require one.
#[test]
fn an_organization_ca_outside_the_source_scope_is_refused() {
    let anchor = intermediate();
    let now = SystemTime::now();

    let authority = path("authority-unconstrained");
    assert!(matches!(
        accept(&corporate(), &[&authority], &[&anchor], now),
        Err(PathError::Purpose(_))
    ));

    // Another organization's authority, correctly scoped to itself, issuing
    // in the source organization's name.
    let authority = organization_ca(recipient());
    let passport = path("corporate-by-other-organization");
    assert_eq!(
        accept(&passport, &[&authority], &[&anchor], now),
        Err(PathError::NameConstraints)
    );
}

fn accept_ca(
    certificate: &[u8],
    chain: &[&[u8]],
    anchors: &[&[u8]],
    organization: Uuid,
) -> Result<ValidatedPath, PathError> {
    accept_organization_ca(
        &Classical,
        &DEVELOPMENT_PURPOSES,
        certificate,
        &owned(chain),
        &owned(anchors),
        organization,
        SystemTime::now(),
    )
}

// An organization's authority is accepted on the same path: to an admitted
// platform intermediate, the Root optional, with its purpose and exact
// scope, for its own organization only. Bug prevented: an authority
// installed for an organization it was not issued to.
#[test]
fn an_organization_ca_is_accepted_to_its_platform_intermediate() {
    let anchor = intermediate();
    let authority = organization_ca(source());

    let root = root();
    let chains: [&[&[u8]]; 3] = [&[], &[&anchor], &[&anchor, &root]];
    for chain in chains {
        let path = accept_ca(&authority, chain, &[&anchor], source()).unwrap();
        assert_eq!(path.anchor, anchor);
        assert!(path.issuers.is_empty());
    }
    assert!(matches!(
        accept_ca(&authority, &[], &[&anchor], recipient()),
        Err(PathError::Purpose(_))
    ));
}

// An organization's authority issues further, so the path lengths above it
// leave room for it, and its own key usage signs certificates. Bug
// prevented: an authority imported as an issuer although path processing,
// which counts and checks only what is above the target, accepted it.
#[test]
fn an_organization_ca_must_be_usable_as_an_issuer() {
    let authority = organization_ca(source());
    let tight = path("intermediate-tight");
    assert!(matches!(
        accept_ca(&authority, &[], &[&tight], source()),
        Err(PathError::Target(_))
    ));

    // A certificate with the organization's purpose and scope that is not an
    // authority at all (RFC 5280 §4.2.1.9): no basic constraints, or a
    // subject marked as an end entity. The scope requires a name constraint,
    // and path processing refuses one on a certificate that is not an
    // authority (§4.2.1.10), so such a certificate never reaches the scope.
    let anchor = intermediate();
    for fixture in ["authority-no-constraints", "authority-end-entity"] {
        let end_entity = path(fixture);
        assert!(
            matches!(
                accept_ca(&end_entity, &[], &[&anchor], source()),
                Err(PathError::Rejected(_))
            ),
            "{fixture}"
        );
    }

    let authority = path("authority-mute");
    assert_eq!(
        accept_ca(&authority, &[], &[&anchor], source()),
        Err(PathError::Target(
            "an authority not allowed to sign certificates"
        ))
    );
}

const MOUNT: &str = "https://hosted.sid.example.com/i/0123456789abcdef0123456789abcdef";

fn site() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c)
}

fn accept_site(
    certificate: &[u8],
    chain: &[&[u8]],
    anchors: &[&[u8]],
) -> Result<AcceptedParticipant, PathError> {
    accept_participant(
        &Classical,
        &DEVELOPMENT_PURPOSES,
        certificate,
        &owned(chain),
        &owned(anchors),
        SystemTime::now(),
    )
}

// A site the platform enrolled is accepted to the platform intermediate:
// its organization, its site, its mounts and the key its statements are
// verified under, good no longer than the shortest certificate of the path.
// Bug prevented: a site's statement verified under a key nobody checked, or
// an acceptance outliving the certificate it rests on.
#[test]
fn an_enrolled_site_is_accepted_to_the_platform_intermediate() {
    use der::{Decode, Encode};
    let anchor = intermediate();
    let certificate = path("participant");
    let accepted = accept_site(&certificate, &[&anchor, &root()], &[&anchor]).unwrap();
    assert_eq!(accepted.participant.organization, recipient());
    assert_eq!(accepted.participant.site, site());
    assert_eq!(
        accepted.participant.mounts,
        [crate::participant::Mount::parse(MOUNT).unwrap()]
    );
    assert_eq!(
        accepted.public_key,
        x509_cert::Certificate::from_der(&certificate)
            .unwrap()
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap()
    );
    assert_eq!(accepted.until, not_after_of(&certificate));
    assert!(accepted.path.issuers.is_empty());
    assert_eq!(accepted.path.anchor, anchor);
}

// Only the platform enrolls a site. An organization's authority signing a
// participant certificate for a site of its own organization passes every
// signature and name constraint, and is still refused; so is a certificate
// of another purpose, one no admitted intermediate signed, and one a
// stranger signed under the intermediate's name. Bug prevented: an
// organization conferring platform membership on a site, or a passport or
// TLS certificate taken as a site's enrollment.
#[test]
fn only_the_platform_enrolls_a_site() {
    let anchor = intermediate();
    let authority = organization_ca(recipient());
    let by_organization = path("participant-by-organization");
    assert_eq!(
        accept_site(&by_organization, &[&authority], &[&anchor]),
        Err(PathError::Purpose(
            "an organization's authority issues only for its organization"
        ))
    );

    for fixture in [
        "participant-as-passport",
        "participant-as-key-association",
        "participant-as-tls-server",
    ] {
        let other = path(fixture);
        assert_eq!(
            accept_site(&other, &[], &[&anchor]),
            Err(PathError::Participant(
                crate::participant::ParticipantError::Purpose
            )),
            "{fixture}"
        );
    }

    let genuine = path("participant");
    assert_eq!(accept_site(&genuine, &[], &[]), Err(PathError::NoAnchor));
    let forged = path("participant-forged");
    assert!(matches!(
        accept_site(&forged, &[], &[&anchor]),
        Err(PathError::Rejected(_))
    ));
}
