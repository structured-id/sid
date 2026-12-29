use super::super::admitted_disclosure::UseDecision;
use super::*;

const USE: [u8; 32] = [1; 32];
const OTHER_USE: [u8; 32] = [2; 32];

fn scopes(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).to_owned()).collect()
}

fn known(value: &str, verified: Option<bool>) -> DisclosedValue {
    DisclosedValue {
        value: value.into(),
        verified,
    }
}

/// A Profile of this installation holding a name and an email.
fn local() -> ClaimValues {
    ClaimValues {
        values: vec![
            ("given_name", known("Ada", None)),
            ("email", known("ada@example.com", Some(false))),
        ],
        confirmed: Vec::new(),
        whole: true,
        uses: None,
    }
}

/// An outside identity whose entry for `scope` answered `answered`, keeping
/// an email and a phone number.
fn incoming(scope: [u8; 32], answered: &[ClaimRequest]) -> ClaimValues {
    ClaimValues {
        values: vec![
            ("email", known("ada@example.org", Some(true))),
            ("phone_number", known("+15550100", None)),
        ],
        confirmed: Vec::new(),
        whole: false,
        uses: Some(vec![UseDecision {
            scope,
            whole_for: None,
            answered: answered.iter().map(KeptClaim::from).collect(),
            declined: Vec::new(),
        }]),
    }
}

fn names(released: &[ReleasedClaim]) -> Vec<&str> {
    released.iter().map(|c| c.claim_name.as_str()).collect()
}

/// A local Profile is covered for the values its scopes ask for, read when
/// released: a later edit is seen, `openid` alone covers nothing. Bug
/// prevented: an own application shown the values of its first sign-in for
/// good, or fields nobody asked for.
#[test]
fn a_local_profile_is_covered_for_its_scopes() {
    let own = OwnUse::of(&[], &scopes(&["openid", "email"]), &local(), USE).unwrap();
    assert_eq!(names(&own.released(&local(), USE)), ["email"]);

    let mut edited = local();
    edited.values[1].1 = known("lovelace@example.com", Some(true));
    assert_eq!(
        own.released(&edited, USE)[0].disclosed,
        known("lovelace@example.com", Some(true))
    );

    let bare = OwnUse::of(&[], &scopes(&["openid"]), &local(), USE).unwrap();
    assert!(bare.released(&local(), USE).is_empty());
}

/// A claim the client registered is covered in the form it registered, also
/// when a scope asks for it too. Bug prevented: `email` asked by its scope
/// recorded as the plain value beside a registered confirmation (the address
/// disclosed) or a registered verified value (a later unverified address
/// disclosed).
#[test]
fn a_registered_request_keeps_its_form_beside_a_scope() {
    let asked = scopes(&["openid", "email"]);
    let verified = |state| {
        let mut values = local();
        values.values[1].1 = known("ada@example.com", Some(state));
        values
    };

    let confirmation = ClaimRequest::optional("email", ClaimType::Attestation);
    let own = OwnUse::of(&[confirmation], &asked, &verified(true), USE).unwrap();
    let released = own.released(&verified(true), USE);
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].claim_type, ClaimType::Attestation);
    assert_eq!(released[0].disclosed, known("", Some(true)));

    let value = ClaimRequest::required("email", ClaimType::Data).verified();
    let own = OwnUse::of(&[value], &asked, &verified(true), USE).unwrap();
    assert_eq!(
        own.released(&verified(true), USE)[0].disclosed,
        known("ada@example.com", Some(true))
    );
    assert!(
        own.released(&verified(false), USE).is_empty(),
        "an address changed to an unverified one is not released"
    );
}

/// What an outside identity's entry answered is released only while its kept
/// decision for this very use still answers it. Bug prevented: a claim
/// refused at a later entry of this application read from what another
/// application's entry left in the shared snapshot.
#[test]
fn an_outside_claim_is_released_only_while_this_use_answers_it() {
    let asked = [ClaimRequest::optional("email", ClaimType::Data)];
    let openid = scopes(&["openid"]);
    let own = OwnUse::of(&asked, &openid, &incoming(USE, &asked), USE).unwrap();
    assert_eq!(names(&own.released(&incoming(USE, &asked), USE)), ["email"]);
    assert!(own.released(&incoming(USE, &[]), USE).is_empty());
    assert!(own.released(&incoming(OTHER_USE, &asked), USE).is_empty());
}

/// An outside identity is covered only for registered requests its entry for
/// this use answered. Bug prevented: an ordinary `phone` scope, or what the
/// entry of another application brought, widening the signed request.
#[test]
fn an_outside_identity_is_covered_only_for_what_this_use_answered() {
    let email = ClaimRequest::optional("email", ClaimType::Data);
    let asked = [email.clone()];
    let all = scopes(&["openid", "email", "phone"]);

    let own = OwnUse::of(&asked, &all, &incoming(USE, &asked), USE).unwrap();
    assert_eq!(names(&own.released(&incoming(USE, &asked), USE)), ["email"]);

    let elsewhere = OwnUse::of(&asked, &all, &incoming(OTHER_USE, &asked), USE).unwrap();
    assert!(elsewhere.released(&incoming(USE, &asked), USE).is_empty());

    let unregistered = OwnUse::of(&[], &all, &incoming(USE, &asked), USE).unwrap();
    assert!(
        unregistered
            .released(&incoming(USE, &asked), USE)
            .is_empty()
    );
}

/// A required claim without an answer in the form asked refuses the
/// authorization, and one a verification alone answers never yields the
/// value. Bug prevented: an attested email taken for the address.
#[test]
fn a_required_claim_is_answered_in_its_form() {
    let address = ClaimRequest::required("email", ClaimType::Data);
    let attested = ClaimRequest::required("email", ClaimType::Attestation);
    let openid = scopes(&["openid"]);

    assert_eq!(
        OwnUse::of(
            std::slice::from_ref(&address),
            &openid,
            &incoming(USE, std::slice::from_ref(&attested)),
            USE,
        ),
        Err(RequiredClaimMissing("email".into()))
    );

    let values = incoming(USE, std::slice::from_ref(&attested));
    let own = OwnUse::of(std::slice::from_ref(&attested), &openid, &values, USE).unwrap();
    let released = own.released(&values, USE);
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].claim_type, ClaimType::Attestation);
    assert_eq!(released[0].disclosed, known("", Some(true)));

    let verified = ClaimRequest::required("email", ClaimType::Data).verified();
    assert_eq!(
        OwnUse::of(&[verified], &openid, &local(), USE),
        Err(RequiredClaimMissing("email".into())),
        "an unverified local email does not answer a verified one"
    );
}

/// Scopes outside sign-in and the standard profile claims stay the holder's
/// decision. Bug prevented: an own application given offline access or an
/// API's actions without anyone deciding.
#[test]
fn other_scopes_are_not_covered() {
    assert_eq!(
        OwnUse::beyond(&scopes(&[
            "openid",
            "offline_access",
            "email",
            "files:read"
        ])),
        scopes(&["offline_access", "files:read"])
    );
}

/// Every claim and form survives storage as itself, and a record naming an
/// unknown one is refused. Bug prevented: a claim read back as its
/// neighbour, or a newer record silently narrowed.
#[test]
fn a_record_is_stored_exactly() {
    for (claim, name) in CLAIMS.iter().enumerate() {
        for form in 0..FORMS {
            let request = asked_as(name, form);
            assert_eq!(bit(&request), Some(position(claim, form)));
            let own = OwnUse(position(claim, form));
            assert_eq!(OwnUse::from_stored(own.stored().into()), Ok(own));
        }
    }
    assert!(OwnUse::from_stored(1 << (CLAIMS.len() * FORMS)).is_err());
    assert!(OwnUse::from_stored(-1).is_err());
}
