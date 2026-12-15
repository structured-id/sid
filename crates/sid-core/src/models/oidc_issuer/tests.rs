use super::*;

/// A handle is 32 hex characters from 16 random bytes: long enough that one
/// cannot be guessed, never derived from an organization or name.
#[test]
fn generated_handles_are_opaque_and_distinct() {
    let a = IssuerHandle::generate();
    let b = IssuerHandle::generate();
    assert_eq!(a.as_str().len(), IssuerHandle::LEN);
    assert_ne!(a, b);
    assert_eq!(IssuerHandle::parse(a.as_str()).unwrap(), a);
}

/// Only the exact generated shape is a handle: a request path segment that
/// is not one fails before any lookup.
#[test]
fn malformed_handles_are_refused() {
    for text in [
        "",
        "abc",
        "0123456789abcdef0123456789abcde",   // 31 characters
        "0123456789abcdef0123456789abcdef0", // 33 characters
        "0123456789ABCDEF0123456789ABCDEF",  // upper case
        "0123456789abcdef0123456789abcdeg",  // not hex
        "../3456789abcdef0123456789abcdef",  // path traversal
        "0123456789abcdef 123456789abcdef",  // space
    ] {
        assert!(IssuerHandle::parse(text).is_err(), "accepted {text:?}");
    }
}

/// A stored or transmitted handle is validated when it is read back.
#[test]
fn serde_refuses_a_malformed_handle() {
    let handle = IssuerHandle::generate();
    let json = serde_json::to_string(&handle).unwrap();
    assert_eq!(json, format!("\"{handle}\""));
    assert_eq!(serde_json::from_str::<IssuerHandle>(&json).unwrap(), handle);
    assert!(serde_json::from_str::<IssuerHandle>("\"../etc\"").is_err());
}

#[test]
fn authority_round_trips_and_refuses_unknown_values() {
    assert_eq!(
        "local".parse::<IssuerAuthority>().unwrap(),
        IssuerAuthority::Local
    );
    assert_eq!(IssuerAuthority::Local.as_str(), "local");
    assert!("global".parse::<IssuerAuthority>().is_err());
    assert!("".parse::<IssuerAuthority>().is_err());
}

/// The sealed private key is bound to its issuer and generation, so a sealed
/// value copied to another issuer's row does not open there.
#[test]
fn signing_key_context_names_issuer_and_generation() {
    let issuer = IssuerId::generate();
    let one = IssuerSigningKey::sealing_context(issuer, 1);
    assert_eq!(one, format!("oidc-issuer-key:{issuer}:1"));
    assert_ne!(one, IssuerSigningKey::sealing_context(issuer, 2));
    assert_ne!(
        one,
        IssuerSigningKey::sealing_context(IssuerId::generate(), 1)
    );
}

fn at(second: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(second).unwrap()
}

/// An activated key `generation` of `issuer_id`, published and activated
/// at `activated`.
fn key_for(issuer_id: IssuerId, generation: u32) -> IssuerSigningKey {
    activated(issuer_id, generation, at(100))
}

fn activated(issuer_id: IssuerId, generation: u32, when: jiff::Timestamp) -> IssuerSigningKey {
    IssuerSigningKey {
        issuer_id,
        generation,
        key_id: format!("kid-{generation}"),
        public_key: IssuerPublicKey::Ed25519([7; 32]),
        sealed_private_key: vec![1],
        created_at: when,
        published_at: Some(when),
        activated_at: Some(when),
    }
}

/// A Standby key, its publication recorded at `published` when given.
fn standby(
    issuer_id: IssuerId,
    generation: u32,
    published: Option<jiff::Timestamp>,
) -> IssuerSigningKey {
    IssuerSigningKey {
        published_at: published,
        activated_at: None,
        ..key_for(issuer_id, generation)
    }
}

/// The latest activation signs, whichever generation it is: two prepared
/// keys can be activated in either order. An unactivated key stays Standby
/// below an Active one; only the formerly Active keys are Retiring.
/// Bug prevented: a higher Standby key passing for Retiring or a lower
/// generation activated later never signing.
#[test]
fn the_latest_activation_signs() {
    let id = IssuerId::generate();
    let first = activated(id, 1, at(100));
    // Generation 3 was activated before generation 2.
    let third = activated(id, 3, at(200));
    let second = activated(id, 2, at(300));
    let fourth = standby(id, 4, Some(at(150)));
    let keys = [first.clone(), second.clone(), third.clone(), fourth.clone()];
    assert_eq!(
        IssuerSigningKey::active(&keys, SigningAlgorithm::EdDSA)
            .unwrap()
            .generation,
        2
    );
    assert_eq!(first.state(&keys), KeyState::Retiring);
    assert_eq!(third.state(&keys), KeyState::Retiring);
    assert_eq!(second.state(&keys), KeyState::Active);
    let lower_standby = standby(id, 2, Some(at(150)));
    let keys = [first, lower_standby.clone(), third, fourth];
    assert_eq!(lower_standby.state(&keys), KeyState::Standby);
}

/// An RSA key with `generation`, activated at `when` when given.
fn rsa(issuer_id: IssuerId, generation: u32, when: Option<jiff::Timestamp>) -> IssuerSigningKey {
    IssuerSigningKey {
        public_key: IssuerPublicKey::Rsa {
            modulus: vec![0xC5; 256],
            exponent: vec![1, 0, 1],
        },
        published_at: Some(at(50)),
        activated_at: when,
        ..key_for(issuer_id, generation)
    }
}

/// What is tested: each algorithm has its own Active key. Activating an RSA
/// key leaves the Ed25519 key Active, and a later Ed25519 activation leaves
/// the RSA key Active. Bug prevented: one Active key per issuer, so the
/// latest activation of either algorithm stopped the other from signing.
#[test]
fn each_algorithm_has_its_own_active_key() {
    let id = IssuerId::generate();
    let ed = activated(id, 1, at(100));
    let rs = rsa(id, 2, Some(at(200)));
    let keys = [ed.clone(), rs.clone()];
    assert_eq!(ed.state(&keys), KeyState::Active);
    assert_eq!(rs.state(&keys), KeyState::Active);
    assert_eq!(
        IssuerSigningKey::active(&keys, SigningAlgorithm::EdDSA).map(|k| k.generation),
        Some(1)
    );
    assert_eq!(
        IssuerSigningKey::active(&keys, SigningAlgorithm::Rs256).map(|k| k.generation),
        Some(2)
    );

    let rotated = activated(id, 3, at(300));
    let keys = [ed.clone(), rs.clone(), rotated.clone()];
    assert_eq!(ed.state(&keys), KeyState::Retiring);
    assert_eq!(rotated.state(&keys), KeyState::Active);
    assert_eq!(
        rs.state(&keys),
        KeyState::Active,
        "an Ed25519 rotation retired RSA"
    );
}

/// The keys an issuer is provisioned with each sign from creation: one whose
/// only RSA key waits as Standby has none to sign RS256 ID tokens with. A
/// stored history may hold such a key, though: an issuer provisioned with
/// EdDSA alone, whose host later generates RSA, adds its first RSA key as
/// Standby until its publication window has passed, and that history stays
/// valid for snapshots and restore.
/// Bug prevented: adding a first RSA key making the installation
/// unexportable until the key is activated.
#[test]
fn the_first_key_of_each_algorithm_is_active_when_provisioned() {
    let issuer = some_issuer();
    let both = [key_for(issuer.id, 1), rsa(issuer.id, 2, Some(at(100)))];
    assert!(issuer.check_provisioned_keys(&both).is_ok());
    assert!(issuer.check_keys(&both).is_ok());
    let waiting = [key_for(issuer.id, 1), rsa(issuer.id, 2, None)];
    assert!(issuer.check_provisioned_keys(&waiting).is_err());
    assert!(issuer.check_keys(&waiting).is_ok());
}

#[test]
fn signing_algorithm_round_trips_its_jose_name() {
    for algorithm in [SigningAlgorithm::EdDSA, SigningAlgorithm::Rs256] {
        assert_eq!(
            algorithm.as_str().parse::<SigningAlgorithm>(),
            Ok(algorithm)
        );
    }
    assert!("ES256".parse::<SigningAlgorithm>().is_err());
}

/// An activation is stamped after the latest one even when the clock reads
/// earlier, so the order of activations is the order they committed in.
#[test]
fn an_activation_is_stamped_after_the_latest() {
    let id = IssuerId::generate();
    let keys = [activated(id, 1, at(500)), standby(id, 2, Some(at(100)))];
    let stamped = IssuerSigningKey::activation_time(&keys, at(400));
    assert!(stamped > at(500), "{stamped}");
    assert_eq!(IssuerSigningKey::activation_time(&keys, at(900)), at(900));
}

/// Only a Standby key may be activated, once its recorded publication is no
/// later than the window's start; one whose publication is not recorded is
/// Unpublished, never activated.
#[test]
fn activation_needs_a_standby_key_published_long_enough() {
    let id = IssuerId::generate();
    let keys = [
        key_for(id, 1),
        standby(id, 2, Some(at(1_000))),
        standby(id, 3, None),
    ];
    assert_eq!(
        keys[0].activation_refusal(&keys, at(1_000)),
        Some(KeyActivationRefusal::NotStandby)
    );
    assert_eq!(
        keys[1].activation_refusal(&keys, at(999)),
        Some(KeyActivationRefusal::TooEarly {
            published_at: at(1_000)
        })
    );
    assert_eq!(keys[1].activation_refusal(&keys, at(1_000)), None);
    assert_eq!(
        keys[2].activation_refusal(&keys, at(5_000)),
        Some(KeyActivationRefusal::Unpublished)
    );
}

/// A key history is generations 1, 2, … in order with an active first key;
/// any number of Standby keys may wait among them.
#[test]
fn a_key_history_starts_with_an_active_key() {
    let issuer = some_issuer();
    let keys = [
        key_for(issuer.id, 1),
        standby(issuer.id, 2, Some(at(100))),
        key_for(issuer.id, 3),
        standby(issuer.id, 4, None),
    ];
    assert!(issuer.check_keys(&keys).is_ok());
    assert!(issuer.check_keys(&[standby(issuer.id, 1, None)]).is_err());
}

fn some_issuer() -> OidcIssuer {
    OidcIssuer {
        id: IssuerId::generate(),
        handle: IssuerHandle::generate(),
        canonical_url: "https://sid.example.com/i/x".into(),
        authority: IssuerAuthority::Local,
        recipient_org: OrgId::generate(),
        created_at: jiff::Timestamp::now(),
    }
}

/// An issuer is created with its own generation-1 key, never another
/// issuer's key or a later generation.
#[test]
fn first_key_must_be_the_issuers_generation_one() {
    let issuer = some_issuer();
    assert!(issuer.check_first_key(&key_for(issuer.id, 1)).is_ok());
    assert!(matches!(
        issuer.check_first_key(&key_for(IssuerId::generate(), 1)),
        Err(crate::Error::Validation(_))
    ));
    assert!(matches!(
        issuer.check_first_key(&key_for(issuer.id, 2)),
        Err(crate::Error::Validation(_))
    ));
    assert!(matches!(
        issuer.check_first_key(&key_for(issuer.id, 0)),
        Err(crate::Error::Validation(_))
    ));
    // The first key signs from the start.
    assert!(matches!(
        issuer.check_first_key(&standby(issuer.id, 1, None)),
        Err(crate::Error::Validation(_))
    ));
}

/// A client belongs to the issuer of its own organization only: a client of
/// another organization, or of none, gets nothing from this issuer.
#[test]
fn an_issuer_serves_only_its_organizations_clients() {
    let issuer = some_issuer();
    assert!(issuer.serves(Some(issuer.recipient_org)));
    assert!(!issuer.serves(Some(OrgId::generate())));
    assert!(!issuer.serves(None));
}

/// Debug output never contains the sealed key bytes.
#[test]
fn signing_key_debug_hides_the_sealed_key() {
    let key = IssuerSigningKey {
        // An id that itself contains "171", the decimal of the sealed byte.
        issuer_id: IssuerId::parse("01a12a66-9149-75ab-be43-171a898242a2").unwrap(),
        generation: 1,
        key_id: "kid".into(),
        public_key: IssuerPublicKey::Ed25519([7; 32]),
        sealed_private_key: vec![0xAB; 48],
        // A fixed time: the current one can itself contain "171".
        created_at: jiff::Timestamp::UNIX_EPOCH,
        published_at: Some(jiff::Timestamp::UNIX_EPOCH),
        activated_at: Some(jiff::Timestamp::UNIX_EPOCH),
    };
    let shown = format!("{key:?}");
    // The bytes as a derived Debug prints them; a bare "171" also occurs in
    // ids and timestamps.
    assert!(!shown.contains("171, 171"), "sealed bytes printed: {shown}");
    assert!(shown.contains("REDACTED"));
}
