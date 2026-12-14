// SPDX-License-Identifier: AGPL-3.0-only
use std::time::{Duration, SystemTime};

use der::oid::AssociatedOid;
use p256::ecdsa::SigningKey;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{BasicConstraints, SubjectAltName};

use super::*;
use crate::participant::{mounts_name, participant_subject};
use crate::passport_path::Classical;
use crate::purpose::DEVELOPMENT_PURPOSES;
use crate::test_certificates::{
    Stated, authority, current, extension, key, name, purposes, signs, signs_certificates,
};

const ROOT: u8 = 1;
const INTERMEDIATE: u8 = 2;
const SITE: u8 = 5;
const NEIGHBOUR: u8 = 6;

const ROOT_NAME: &str = "CN=SID Root";
const INTERMEDIATE_NAME: &str = "CN=SID Platform Intermediate";

const MOUNT: &str = "https://hosted.sid.example.com/i/0123456789abcdef0123456789abcdef";
const NEIGHBOUR_MOUNT: &str = "https://hosted.sid.example.com/i/fedcba9876543210fedcba9876543210";

fn organization() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0b0b)
}

fn site() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c)
}

fn intermediate() -> Vec<u8> {
    Stated {
        subject: name(INTERMEDIATE_NAME),
        serial: 2,
        validity: current(),
        extensions: vec![
            authority(Some(1)),
            signs_certificates(),
            purposes(&[DEVELOPMENT_PURPOSES.platform_intermediate]),
        ],
    }
    .signed(&key(INTERMEDIATE), &name(ROOT_NAME), &key(ROOT))
}

fn participant_extensions(mounts: &[&str]) -> Vec<Extension> {
    let mounts: Vec<Mount> = mounts.iter().map(|m| Mount::parse(m).unwrap()).collect();
    vec![
        extension(
            BasicConstraints::OID,
            true,
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        ),
        signs(),
        purposes(&[DEVELOPMENT_PURPOSES.federation_participant]),
        extension(SubjectAltName::OID, false, &mounts_name(&mounts).unwrap()),
    ]
}

/// The participant certificate of site `site` of `organization`, with the
/// key of `seed`, entered at `mounts`.
fn enrolled(organization: Uuid, site: Uuid, seed: u8, mounts: &[&str]) -> Vec<u8> {
    Stated {
        subject: participant_subject(organization, site).unwrap(),
        serial: 11,
        validity: current(),
        extensions: participant_extensions(mounts),
    }
    .signed(&key(seed), &name(INTERMEDIATE_NAME), &key(INTERMEDIATE))
}

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// The site's invitation at [`MOUNT`], valid from a minute ago for five.
fn invited() -> Invitation {
    Invitation {
        organization: organization(),
        site: site(),
        mount: Mount::parse(MOUNT).unwrap(),
        code: [7; CODE_LEN],
        not_before: now() - 60,
        not_after: now() + 240,
        certificate: enrolled(organization(), site(), SITE, &[MOUNT]),
        chain: vec![],
    }
}

/// `payload` under the signature of the key of `seed`.
fn signed_by(payload: &[u8], seed: u8) -> Vec<u8> {
    use p256::ecdsa::signature::Signer;
    let key: SigningKey = key(seed);
    sealed(payload, |input| {
        let signature: p256::ecdsa::Signature = key.sign(input);
        Ok::<_, std::convert::Infallible>(signature.to_bytes().into())
    })
    .unwrap()
}

fn verify(jws: &[u8]) -> Result<VerifiedInvitation, InvitationError> {
    verify_invitation(
        &Classical,
        &DEVELOPMENT_PURPOSES,
        jws,
        &[intermediate()],
        SystemTime::now(),
    )
}

// A site's invitation is accepted as that site's own: the code and entry are
// read back as signed, and the inviter is the organization and site its
// certificate enrolls. Bug prevented: a platform attributing a registration
// to another inviter than the one that signed.
#[test]
fn a_sites_invitation_is_accepted_as_its_own() {
    let invitation = invited();
    let verified = verify(&signed_by(&invitation.payload(), SITE)).unwrap();
    assert_eq!(verified.invitation, invitation);
    assert_eq!(
        verified.participant.participant.organization,
        organization()
    );
    assert_eq!(verified.participant.participant.site, site());
    assert_eq!(Invitation::read(&invitation.payload()), Ok(invitation));
}

// A genuine site cannot invite in the name of another organization or site,
// or at an entry its certificate does not list. Bug prevented: a permitted
// organization's neighbour attributing its visitors to it, or the reverse.
#[test]
fn a_site_invites_only_for_itself() {
    let neighbour_entry = Invitation {
        mount: Mount::parse(NEIGHBOUR_MOUNT).unwrap(),
        ..invited()
    };
    assert_eq!(
        verify(&signed_by(&neighbour_entry.payload(), SITE)),
        Err(InvitationError::Scope("entry mounts"))
    );
    let other_site = Invitation {
        site: Uuid::from_u128(1),
        ..invited()
    };
    assert_eq!(
        verify(&signed_by(&other_site.payload(), SITE)),
        Err(InvitationError::Scope("site"))
    );
    let other_organization = Invitation {
        organization: Uuid::from_u128(3),
        ..invited()
    };
    assert_eq!(
        verify(&signed_by(&other_organization.payload(), SITE)),
        Err(InvitationError::Scope("organization"))
    );
}

// The invitation is signed by the enrolled key, over the exact bytes, as
// this kind of statement, and within its time. Another key, a changed code
// under the original signature, a site admission envelope carrying the same
// bytes, an invitation before or after its window, and one without an
// admitted intermediate are refused. Bug prevented: a visitor altering the
// code to reuse a signature, or a statement signed for another purpose
// accepted as an invitation.
#[test]
fn only_the_signed_invitation_in_its_time_is_accepted() {
    let invitation = invited();
    let genuine = signed_by(&invitation.payload(), SITE);
    assert_eq!(
        verify(&signed_by(&invitation.payload(), NEIGHBOUR)),
        Err(InvitationError::Envelope(PresentationError::Signature))
    );

    let recoded = Invitation {
        code: [8; CODE_LEN],
        ..invitation.clone()
    };
    let mut altered: Value = serde_json::from_slice(&genuine).unwrap();
    altered["payload"] = json!(URL_SAFE_NO_PAD.encode(recoded.payload()));
    assert_eq!(
        verify(&serde_json::to_vec(&altered).unwrap()),
        Err(InvitationError::Envelope(PresentationError::Signature))
    );

    let mut retyped: Value = serde_json::from_slice(&genuine).unwrap();
    retyped["signatures"][0]["protected"] = json!(
        URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "alg": ES256,
                "typ": crate::admission::ADMISSION_TYP,
            }))
            .unwrap()
        )
    );
    assert_eq!(
        verify(&serde_json::to_vec(&retyped).unwrap()),
        Err(InvitationError::Envelope(PresentationError::Envelope(
            "of another type"
        )))
    );

    for (not_before, not_after) in [(now() + 60, now() + 300), (now() - 300, now() - 60)] {
        let untimely = Invitation {
            not_before,
            not_after,
            ..invitation.clone()
        };
        assert_eq!(
            verify(&signed_by(&untimely.payload(), SITE)),
            Err(InvitationError::Time)
        );
    }

    assert!(matches!(
        verify_invitation(
            &Classical,
            &DEVELOPMENT_PURPOSES,
            &genuine,
            &[],
            SystemTime::now() + Duration::from_secs(1),
        ),
        Err(InvitationError::Path(PathError::NoAnchor))
    ));
}

// The one spelling is the same in every build: members in the order of
// their names. Run also with `--features serde_json/preserve_order`.
#[test]
fn the_spelling_does_not_follow_the_map_build() {
    let payload = String::from_utf8(invited().payload()).unwrap();
    let mut names = Vec::new();
    let mut rest = payload.as_str();
    while let Some(start) = rest.find("\":") {
        let before = &rest[..start];
        names.push(before[before.rfind('"').unwrap() + 1..].to_owned());
        rest = &rest[start + 2..];
    }
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names.len(), 10, "{payload}");
    assert_eq!(names, sorted, "{payload}");
}

// An invitation has one spelling and exactly its members. An unknown
// member, another type, version or purpose, a code that is not 256 bits, a
// window longer than an invitation is kept, spacing and a missing
// certificate are refused. Bug prevented: a long-lived invitation stood in
// for an account grant, or a member the verifier cannot check rode along.
#[test]
fn an_invitation_has_one_spelling() {
    let invitation = invited();
    let document = || -> Value { serde_json::from_slice(&invitation.payload()).unwrap() };
    let refused = |document: Value, why: &'static str| {
        assert_eq!(
            Invitation::read(&serde_json::to_vec(&document).unwrap()),
            Err(InvitationError::Statement(why)),
            "{why}"
        );
    };
    let mut extra = document();
    extra["roles"] = json!(["admin"]);
    refused(extra, "not exactly the version 1 members");
    let mut missing = document();
    missing.as_object_mut().unwrap().remove("code");
    refused(missing, "not exactly the version 1 members");
    for (member, value, why) in [
        ("type", json!("SIDLoginAdmission"), "of another type"),
        ("version", json!(2), "of another version"),
        ("purpose", json!("login-admission"), "for another purpose"),
        (
            "code",
            json!(URL_SAFE_NO_PAD.encode([1_u8; 16])),
            "without a 256-bit code",
        ),
        ("code", json!("not base64url!"), "without a 256-bit code"),
        ("not_before", json!(1.5), "without exact integer times"),
        ("x5c", json!([]), "without a site certificate"),
    ] {
        let mut changed = document();
        changed[member] = value;
        refused(changed, why);
    }
    let mut inverted = document();
    inverted["not_before"] = json!(invitation.not_after + 1);
    refused(inverted, "with an empty time");
    let mut long = document();
    long["not_after"] = json!(invitation.not_before + MAX_WINDOW_SECS + 1);
    refused(long, "valid for longer than an invitation is");

    let spaced = serde_json::to_vec_pretty(&document()).unwrap();
    assert_eq!(
        Invitation::read(&spaced),
        Err(InvitationError::Statement("not in its one spelling"))
    );
}
