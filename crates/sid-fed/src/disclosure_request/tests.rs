// SPDX-License-Identifier: AGPL-3.0-only
use std::time::SystemTime;

use p256::ecdsa::SigningKey;

use super::*;
use crate::participant::{Mount, Participant};
use crate::test_support::{fixture, key};

/// The end entity key the site's fixed participant certificate certifies,
/// and another one.
const SITE_KEY: u8 = 5;
const OTHER_KEY: u8 = 6;
const MOUNT: &str = "https://hosted.sid.example.com/i/0123456789abcdef0123456789abcdef";

fn organization() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0b0b)
}

fn site() -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c)
}

/// The site's fixed participant certificate, certifying the key of
/// [`SITE_KEY`] at [`MOUNT`].
fn certificate() -> Vec<u8> {
    fixture("admission/site")
}

fn participant() -> Participant {
    Participant {
        organization: sid_core::models::OrgId::from_uuid(organization()).unwrap(),
        site: sid_core::models::SiteId::from_uuid(site()).unwrap(),
        mounts: vec![Mount::parse(MOUNT).unwrap()],
    }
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

const ENTRY: EntryContext<'static> = EntryContext {
    issuer: "https://central.sid.example.com",
    client_id: "b-installation",
    redirect_uri: "https://b.sid.example.com/auth/federation/callback",
    nonce: "n-1",
    state: "s-1",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
};

fn claim(name: &str, level: ClaimLevel) -> RequestedClaim {
    RequestedClaim {
        name: name.into(),
        kind: ClaimKind::Data,
        level,
        subscription: ClaimSubscription::None,
        justification: None,
        requires_verification: false,
    }
}

/// The site's request for [`ENTRY`], ending in five minutes.
fn requested(claims: Vec<RequestedClaim>) -> DisclosureRequest {
    DisclosureRequest {
        organization: organization(),
        site: site(),
        issuer: ENTRY.issuer.into(),
        client_id: ENTRY.client_id.into(),
        redirect_uri: ENTRY.redirect_uri.into(),
        nonce: ENTRY.nonce.into(),
        state: ENTRY.state.into(),
        code_challenge: ENTRY.code_challenge.into(),
        not_after: now() + 300,
        claims,
        held_disclosure: None,
        invitation: None,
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

fn verify(
    jws: &[u8],
    entry: &EntryContext<'_>,
) -> Result<DisclosureRequest, DisclosureRequestError> {
    verify_disclosure_request(
        jws,
        &certificate(),
        &participant(),
        entry,
        SystemTime::now(),
    )
}

// The site's request for exactly this entry verifies with its enrolled key
// and reads back the claims as signed, the empty set included: an entry
// asking for identity alone states so. Bug prevented: a request the issuer
// could not tell from one a browser assembled, or an empty request that is
// indistinguishable from none.
#[test]
fn a_site_request_for_its_entry_verifies() {
    let claims = vec![
        claim("given_name", ClaimLevel::Required),
        claim("phone_number", ClaimLevel::Optional),
    ];
    let request = requested(claims.clone());
    let verified = verify(&signed_by(&request.payload(), SITE_KEY), &ENTRY).unwrap();
    assert_eq!(verified.claims, claims);

    let empty = requested(Vec::new());
    let verified = verify(&signed_by(&empty.payload(), SITE_KEY), &ENTRY).unwrap();
    assert!(verified.claims.is_empty());
}

// The digest a statement made for one sign-in names the request by is the
// same for the site that signed it and for an issuer that read it out of an
// authorization request, which writes the envelope out anew; another request
// has another one. Bug prevented: a confirmation of the issuer refused
// because the envelope's members came back in another order.
#[test]
fn a_request_keeps_its_digest_through_an_authorization_request() {
    let request = requested(vec![claim("given_name", ClaimLevel::Required)]);
    let mut envelope: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&signed_by(&request.payload(), SITE_KEY)).unwrap();
    // Spelled otherwise than it was signed: the members in reverse.
    let members: Vec<String> = std::mem::take(&mut envelope)
        .into_iter()
        .rev()
        .map(|(name, value)| format!("{}:{value}", serde_json::json!(name)))
        .collect();
    let parameter = format!(
        r#"{{"id_token":{{"presentation":{{"{REQUEST_MEMBER}":{{ {} }}}}}}}}"#,
        members.join(" , ")
    );
    let received = carried(&parameter, "presentation").unwrap().unwrap();
    let read = verify(&received, &ENTRY).unwrap();
    assert_eq!(read.digest(), request.digest());
    assert_ne!(requested(Vec::new()).digest(), request.digest());
}

// The statement belongs to one entry: any of its parameters replaced in the
// request it arrives with, another site's key, an end passed or too far, or
// a claim's level changed after signing is refused. Bug prevented: a
// statement replayed for another entry, or a required claim turned optional
// on its way to the issuer.
#[test]
fn a_request_is_refused_outside_its_entry() {
    let request = requested(vec![claim("given_name", ClaimLevel::Required)]);
    let jws = signed_by(&request.payload(), SITE_KEY);
    for (entry, what) in [
        (
            EntryContext {
                nonce: "n-2",
                ..ENTRY
            },
            "nonce",
        ),
        (
            EntryContext {
                state: "s-2",
                ..ENTRY
            },
            "state",
        ),
        (
            EntryContext {
                client_id: "another",
                ..ENTRY
            },
            "client",
        ),
        (
            EntryContext {
                redirect_uri: "https://elsewhere.sid.example.com/callback",
                ..ENTRY
            },
            "redirect URI",
        ),
        (
            EntryContext {
                code_challenge: "another-challenge",
                ..ENTRY
            },
            "code challenge",
        ),
        (
            EntryContext {
                issuer: "https://other.sid.example.com",
                ..ENTRY
            },
            "issuer",
        ),
    ] {
        assert_eq!(
            verify(&jws, &entry),
            Err(DisclosureRequestError::Context(what))
        );
    }

    // Signed by another key than the enrolled site's.
    assert!(matches!(
        verify(&signed_by(&request.payload(), OTHER_KEY), &ENTRY),
        Err(DisclosureRequestError::Envelope(_))
    ));

    // Its end passed, or further than one entry stands.
    for not_after in [now() - 1, now() + MAX_WINDOW_SECS + 60] {
        let timed = DisclosureRequest {
            not_after,
            ..request.clone()
        };
        assert_eq!(
            verify(&signed_by(&timed.payload(), SITE_KEY), &ENTRY),
            Err(DisclosureRequestError::Time)
        );
    }

    // The level relaxed after signing: the signature no longer holds.
    let relaxed = requested(vec![claim("given_name", ClaimLevel::Optional)]).payload();
    let mut envelope: serde_json::Value = serde_json::from_slice(&jws).unwrap();
    envelope["payload"] = json!(URL_SAFE_NO_PAD.encode(&relaxed));
    assert!(matches!(
        verify(&serde_json::to_vec(&envelope).unwrap(), &ENTRY),
        Err(DisclosureRequestError::Envelope(_))
    ));

    // A site of another organization.
    let foreign = DisclosureRequest {
        organization: Uuid::now_v7(),
        ..request.clone()
    };
    assert_eq!(
        verify(&signed_by(&foreign.payload(), SITE_KEY), &ENTRY),
        Err(DisclosureRequestError::Context("organization"))
    );
}

// A statement has one spelling: a claim twice, claims out of name order, a
// demanded claim without its reason or an unknown member are refused.
#[test]
fn a_request_has_one_spelling() {
    let twice = requested(vec![
        claim("given_name", ClaimLevel::Required),
        claim("given_name", ClaimLevel::Optional),
    ]);
    let unordered = requested(vec![
        claim("phone_number", ClaimLevel::Required),
        claim("given_name", ClaimLevel::Required),
    ]);
    let unjustified = requested(vec![claim("email", ClaimLevel::Demanded)]);
    for statement in [twice, unordered, unjustified] {
        assert!(matches!(
            DisclosureRequest::read(&statement.payload()),
            Err(DisclosureRequestError::Statement(_))
        ));
    }
    let mut extra: serde_json::Value =
        serde_json::from_slice(&requested(Vec::new()).payload()).unwrap();
    extra["scope"] = json!("profile");
    assert!(matches!(
        DisclosureRequest::read(&serde_json::to_vec(&extra).unwrap()),
        Err(DisclosureRequestError::Statement(_))
    ));
}

// The invitation a visitor arrived with is signed into the request and read
// back; an entry without one writes no member, and one that is not a
// canonical identifier is refused. Bug prevented: a browser adding,
// replacing or dropping the invitation between the site and the issuer.
#[test]
fn the_invitation_is_signed_with_the_entry() {
    let invited = DisclosureRequest {
        invitation: Some(Uuid::from_u128(9)),
        ..requested(Vec::new())
    };
    let jws = signed_by(&invited.payload(), SITE_KEY);
    assert_eq!(
        verify(&jws, &ENTRY).unwrap().invitation,
        Some(Uuid::from_u128(9))
    );

    let plain: serde_json::Value =
        serde_json::from_slice(&requested(Vec::new()).payload()).unwrap();
    assert!(plain.get("invitation").is_none());

    let mut envelope: serde_json::Value = serde_json::from_slice(&jws).unwrap();
    envelope["payload"] = json!(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&plain).unwrap()));
    assert!(matches!(
        verify(&serde_json::to_vec(&envelope).unwrap(), &ENTRY),
        Err(DisclosureRequestError::Envelope(_))
    ));

    for malformed in [json!(null), json!("9"), json!(9)] {
        let mut changed = plain.clone();
        changed["invitation"] = malformed;
        assert!(matches!(
            DisclosureRequest::read(&serde_json::to_vec(&changed).unwrap()),
            Err(DisclosureRequestError::Statement(_))
        ));
    }
}

// A value required with its verification is signed and read back as one
// claim that requires it; the requirement has one spelling (written only as
// `true`) and is refused for an attestation, which is a verification alone.
// Bug prevented: the requirement lost on its way to the issuer, so the value
// is disclosed without the verification the site needs, or one claim
// carried with two spellings that verify differently.
#[test]
fn a_value_s_verification_is_signed_with_its_claim() {
    let verified_email = RequestedClaim {
        requires_verification: true,
        ..claim("email", ClaimLevel::Required)
    };
    let request = requested(vec![verified_email.clone()]);
    let read = verify(&signed_by(&request.payload(), SITE_KEY), &ENTRY).unwrap();
    assert_eq!(read.claims, vec![verified_email.clone()]);

    let statement: serde_json::Value = serde_json::from_slice(&request.payload()).unwrap();
    let written = |member: serde_json::Value| {
        let mut changed = statement.clone();
        changed["claims"][0]["requires_verification"] = member;
        serde_json::to_vec(&changed).unwrap()
    };
    assert!(matches!(
        DisclosureRequest::read(&written(json!(false))),
        Err(DisclosureRequestError::Statement(_))
    ));
    let attestation = requested(vec![RequestedClaim {
        kind: ClaimKind::Attestation,
        ..verified_email
    }]);
    assert!(matches!(
        DisclosureRequest::read(&attestation.payload()),
        Err(DisclosureRequestError::Statement(_))
    ));
}
