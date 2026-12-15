use super::*;
use crate::test_support::{administrator, keys, member, operation, storage, stored_profile};
use sid_core::models::ActorType;
use sid_plugin::IssuerStore;
use sid_storage::sqlite::SqliteBackend;

/// The keys of a fresh installation with its base issuer, an administrator
/// of it, the store and the issuer's registry.
async fn installation() -> (
    SigningKeys,
    KeyAdministrator,
    Arc<SqliteBackend>,
    Arc<IssuerRegistry>,
    OidcIssuer,
) {
    let storage = storage().await;
    let org = sid_authn::instance_org::ensure(storage.as_ref(), "sid.example.com")
        .await
        .unwrap();
    let issuer = sid_authn::issuer::ensure_base_issuer(
        storage.as_ref(),
        keys().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        org.id,
    )
    .await
    .unwrap();
    let issuers = Arc::new(IssuerRegistry::new(storage.clone(), keys()).with_base_issuer(&issuer));
    let admin = KeyAdministrator::administrator(&administrator(
        stored_profile(storage.as_ref(), "key_admin").await,
    ))
    .unwrap();
    let keys = SigningKeys::new(storage.clone(), issuers.clone(), JwksCachePolicy::DEFAULT);
    (keys, admin, storage, issuers, issuer)
}

/// An issuer of another organization this installation issues to.
async fn sibling_issuer(storage: &SqliteBackend, issuer: &OidcIssuer) -> OidcIssuer {
    let reference = sid_core::models::OrganizationReference {
        id: sid_core::models::OrgId::generate(),
        created_at: issuer.created_at,
    };
    storage
        .insert_organization_reference(&reference, AuditEntry::system("test", "org").into())
        .await
        .unwrap();
    let other = sid_authn::issuer::ensure_local_issuer(
        storage,
        crate::test_support::keys().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        reference.id,
    )
    .await
    .unwrap();
    assert_ne!(other.id, issuer.id);
    other
}

/// The root-addressed base issuer, as its requests address it.
const BASE: &str = "";

fn status(key: &pb::SigningKey) -> pb::KeyStatus {
    pb::KeyStatus::try_from(key.status).unwrap()
}

/// A creation of an EdDSA key for the issuer `handle` names.
fn eddsa_key(handle: &str) -> pb::CreateKeyRequest {
    pb::CreateKeyRequest {
        issuer_handle: handle.into(),
        algorithm: "EdDSA".into(),
    }
}

/// The kid an issuer token is signed under now.
fn signing_kid(signer: &sid_authn::issuer::IssuerSigner) -> String {
    let token = signer.sign(None, &serde_json::json!({})).unwrap();
    jsonwebtoken::decode_header(&token).unwrap().kid.unwrap()
}

/// A created key is Standby: listed and published, while the first key
/// keeps signing. A retried creation, as after a lost reply, answers the same
/// key and creates nothing; another creation prepares a second Standby key.
/// Bug prevented: a new key signing as soon as it is stored, a retried
/// command leaving an extra key, or a second prepared key refused.
#[tokio::test]
async fn a_created_key_waits_and_a_retry_creates_nothing() {
    let (keys, admin, storage, issuers, issuer) = installation().await;
    // The issuer's first keys: EdDSA (generation 1) and RS256 (2).
    let first = issuers.keys(&issuer).await.unwrap()[0].key_id.clone();
    let key = "6f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01";
    let created = keys
        .create(
            admin,
            operation(storage.as_ref(), key).await,
            eddsa_key(BASE),
        )
        .await
        .unwrap();
    assert_eq!(status(&created), pb::KeyStatus::Standby);
    assert_ne!(created.kid, first);

    let again = keys
        .create(
            admin,
            operation(storage.as_ref(), key).await,
            eddsa_key(BASE),
        )
        .await
        .unwrap();
    assert_eq!(again, created);
    let second = keys
        .create(
            admin,
            operation(storage.as_ref(), "6f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02").await,
            eddsa_key(BASE),
        )
        .await
        .unwrap();
    assert_eq!(status(&second), pb::KeyStatus::Standby);
    assert_ne!(second.kid, created.kid);

    let listed = keys
        .list(
            admin,
            pb::ListKeysRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await
        .unwrap()
        .keys;
    assert_eq!(listed.len(), 4);
    assert_eq!(status(&listed[0]), pb::KeyStatus::Active);
    assert_eq!(status(&listed[1]), pb::KeyStatus::Active);
    assert_eq!(listed[2], created);
    assert_eq!(listed[3], second);
    assert_eq!(created.algorithm, "EdDSA");
    let signer = issuers.signer(&issuer).await.unwrap();
    assert_eq!(
        signer.jwks().keys.len(),
        4,
        "both Standby keys are published"
    );
    assert_eq!(signing_kid(&signer), first);
}

/// Activation waits until the key has been published for the JWKS cache
/// lifetime (max-age plus stale-while-revalidate), naming when it may; at
/// that boundary the key signs and the former key is Passive, still
/// published. A retry of the activation after a later rotation answers as
/// the first call did.
/// Bug prevented: tokens signed with a key that relying parties' cached key
/// sets do not contain yet.
#[tokio::test]
async fn activation_waits_for_the_published_window() {
    let (keys, admin, storage, issuers, issuer) = installation().await;
    let created = keys
        .create(
            admin,
            operation(storage.as_ref(), "7f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01").await,
            eddsa_key(BASE),
        )
        .await
        .unwrap();
    let published = issuers.keys(&issuer).await.unwrap()[2]
        .published_at
        .expect("the creation recorded the publication");
    let window = JwksCachePolicy::DEFAULT.publication_window();
    assert_eq!(window, jiff::SignedDuration::from_secs(4200));
    let activate = |kid: &str| pb::ActivateKeyRequest {
        issuer_handle: BASE.into(),
        kid: kid.into(),
    };

    let early = published + window - jiff::SignedDuration::from_secs(1);
    let refused = keys
        .activate(
            admin,
            operation(storage.as_ref(), "7f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02").await,
            activate(&created.kid),
            early,
        )
        .await;
    match refused {
        Err(SigningKeyError::TooEarly { not_before }) => {
            assert_eq!(not_before, published + window)
        }
        other => panic!("{other:?}"),
    }
    let first = issuers.keys(&issuer).await.unwrap()[0].key_id.clone();
    assert_eq!(
        signing_kid(&issuers.signer(&issuer).await.unwrap()),
        first,
        "a refused activation changed the signing key"
    );

    let key = "7f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a03";
    let at = published + window;
    let activated = keys
        .activate(
            admin,
            operation(storage.as_ref(), key).await,
            activate(&created.kid),
            at,
        )
        .await
        .unwrap();
    assert_eq!(activated.kid, created.kid);
    assert_eq!(status(&activated), pb::KeyStatus::Active);
    let listed = keys
        .list(
            admin,
            pb::ListKeysRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await
        .unwrap()
        .keys;
    // The former EdDSA key verifies only; the RS256 key is untouched.
    assert_eq!(status(&listed[0]), pb::KeyStatus::Passive);
    assert_eq!(status(&listed[1]), pb::KeyStatus::Active);
    assert_eq!(status(&listed[2]), pb::KeyStatus::Active);
    assert_eq!(
        signing_kid(&issuers.signer(&issuer).await.unwrap()),
        created.kid
    );

    // A later rotation makes the key Passive; the retried command still
    // answers what it did.
    let next = keys
        .create(
            admin,
            operation(storage.as_ref(), "7f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a04").await,
            eddsa_key(BASE),
        )
        .await
        .unwrap();
    let later = issuers.keys(&issuer).await.unwrap()[3]
        .published_at
        .expect("the creation recorded the publication")
        + window;
    keys.activate(
        admin,
        operation(storage.as_ref(), "7f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a05").await,
        activate(&next.kid),
        later,
    )
    .await
    .unwrap();
    let retried = keys
        .activate(
            admin,
            operation(storage.as_ref(), key).await,
            activate(&created.kid),
            later,
        )
        .await
        .unwrap();
    assert_eq!(retried, activated);
}

/// Only an installation administrator rotates keys in a session, of an
/// issuer this installation has, and only a Standby key: a member, an unknown
/// handle or key, and the Active key are refused without effect.
#[tokio::test]
async fn rotation_is_refused_outside_its_authority_and_states() {
    let (keys, admin, storage, issuers, issuer) = installation().await;
    let member = member(stored_profile(storage.as_ref(), "key_member").await);
    let by_member = KeyAdministrator::administrator(&member);
    assert!(
        matches!(by_member, Err(SigningKeyError::Caller(_))),
        "{by_member:?}"
    );
    let unknown = keys
        .create(
            admin,
            operation(storage.as_ref(), "8f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02").await,
            eddsa_key(&sid_core::models::IssuerHandle::generate().to_string()),
        )
        .await;
    assert!(
        matches!(unknown, Err(SigningKeyError::IssuerNotFound)),
        "{unknown:?}"
    );
    let first = issuers.keys(&issuer).await.unwrap()[0].key_id.clone();
    let now = jiff::Timestamp::now();
    for (kid, expected) in [
        (first.as_str(), "NotStandby"),
        ("no-such-kid", "KeyNotFound"),
    ] {
        let refused = keys
            .activate(
                admin,
                operation(storage.as_ref(), &uuid::Uuid::now_v7().to_string()).await,
                pb::ActivateKeyRequest {
                    issuer_handle: BASE.into(),
                    kid: kid.into(),
                },
                now,
            )
            .await
            .expect_err("refused");
        assert!(format!("{refused:?}").starts_with(expected), "{refused:?}");
    }
    // A key of no algorithm, or of one the issuer does not sign with, is not
    // created: nothing is chosen in its place.
    for (algorithm, expected) in [("", "MissingField"), ("ES256", "UnsupportedAlgorithm")] {
        let refused = keys
            .create(
                admin,
                operation(storage.as_ref(), &uuid::Uuid::now_v7().to_string()).await,
                pb::CreateKeyRequest {
                    issuer_handle: BASE.into(),
                    algorithm: algorithm.into(),
                },
            )
            .await
            .expect_err("refused");
        assert!(format!("{refused:?}").starts_with(expected), "{refused:?}");
    }
    assert_eq!(issuers.keys(&issuer).await.unwrap().len(), 2);
}

/// An RS256 key is rotated on its own: once activated it signs the ID tokens
/// of clients that agreed RS256, the former RS256 key verifies only, and the
/// EdDSA key keeps signing the issuer's own tokens.
/// Bug prevented: an RSA rotation retiring the issuer's EdDSA key, or RS256
/// ID tokens still signed with the former key.
#[tokio::test]
async fn an_rs256_key_rotates_apart_from_the_eddsa_key() {
    let (keys, admin, storage, issuers, issuer) = installation().await;
    let stored = issuers.keys(&issuer).await.unwrap();
    let (eddsa, former_rsa) = (stored[0].key_id.clone(), stored[1].key_id.clone());
    let created = keys
        .create(
            admin,
            operation(storage.as_ref(), "bf0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01").await,
            pb::CreateKeyRequest {
                issuer_handle: BASE.into(),
                algorithm: "RS256".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (created.algorithm.as_str(), created.key_type.as_str()),
        ("RS256", "RSA")
    );
    assert_eq!(created.key_size, 2048);
    let at = issuers.keys(&issuer).await.unwrap()[2]
        .published_at
        .unwrap()
        + JwksCachePolicy::DEFAULT.publication_window();
    keys.activate(
        admin,
        operation(storage.as_ref(), "bf0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02").await,
        pb::ActivateKeyRequest {
            issuer_handle: BASE.into(),
            kid: created.kid.clone(),
        },
        at,
    )
    .await
    .unwrap();

    let listed = keys
        .list(
            admin,
            pb::ListKeysRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await
        .unwrap()
        .keys;
    assert_eq!(
        listed.iter().map(status).collect::<Vec<_>>(),
        [
            pb::KeyStatus::Active,
            pb::KeyStatus::Passive,
            pb::KeyStatus::Active
        ]
    );
    let signer = issuers.signer(&issuer).await.unwrap();
    assert_eq!(signing_kid(&signer), eddsa);
    let id_token = signer
        .sign_as(
            sid_core::models::SigningAlgorithm::Rs256,
            None,
            &serde_json::json!({}),
        )
        .unwrap();
    let header = jsonwebtoken::decode_header(&id_token).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    assert_eq!(header.kid.as_deref(), Some(created.kid.as_str()));
    assert_ne!(created.kid, former_rsa);
}

/// Of two prepared keys, the one named by kid is activated and alone signs;
/// the other stays Standby and can be activated later, after which it signs.
/// Bug prevented: activating a prepared key by its position instead of its
/// kid, or two keys considered Active at once.
#[tokio::test]
async fn two_prepared_keys_are_activated_by_kid() {
    let (keys, admin, storage, issuers, issuer) = installation().await;
    let mut created = Vec::new();
    for key in [
        "9f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01",
        "9f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02",
    ] {
        created.push(
            keys.create(
                admin,
                operation(storage.as_ref(), key).await,
                eddsa_key(BASE),
            )
            .await
            .unwrap(),
        );
    }
    let window = JwksCachePolicy::DEFAULT.publication_window();
    let ready = issuers.keys(&issuer).await.unwrap()[3]
        .published_at
        .unwrap()
        + window;
    let activate = |kid: &str| pb::ActivateKeyRequest {
        issuer_handle: BASE.into(),
        kid: kid.into(),
    };
    let signing_kid = || async { signing_kid(&issuers.signer(&issuer).await.unwrap()) };

    // The later-created key first: the choice is the kid, not the order.
    keys.activate(
        admin,
        operation(storage.as_ref(), "9f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a03").await,
        activate(&created[1].kid),
        ready,
    )
    .await
    .unwrap();
    assert_eq!(signing_kid().await, created[1].kid);
    let statuses = |listed: Vec<pb::SigningKey>| listed.iter().map(status).collect::<Vec<_>>();
    let list = || {
        keys.list(
            admin,
            pb::ListKeysRequest {
                issuer_handle: BASE.into(),
            },
        )
    };
    assert_eq!(
        statuses(list().await.unwrap().keys),
        [
            pb::KeyStatus::Passive,
            pb::KeyStatus::Active,
            pb::KeyStatus::Standby,
            pb::KeyStatus::Active
        ]
    );

    keys.activate(
        admin,
        operation(storage.as_ref(), "9f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a04").await,
        activate(&created[0].kid),
        ready,
    )
    .await
    .unwrap();
    assert_eq!(signing_kid().await, created[0].kid);
    assert_eq!(
        statuses(list().await.unwrap().keys),
        [
            pb::KeyStatus::Passive,
            pb::KeyStatus::Active,
            pb::KeyStatus::Active,
            pb::KeyStatus::Passive
        ]
    );
}

/// A key whose publication was not recorded after its creation (the record
/// lost) is published from its first activation attempt: that attempt is
/// refused until the full window from then, and a later attempt does not
/// move the time it named.
/// Bug prevented: counting the window from the creation, before any JWKS
/// held the key, or a repeated early attempt pushing the activation away.
#[tokio::test]
async fn an_unrecorded_publication_starts_at_the_first_attempt() {
    let (keys, admin, storage, _, issuer) = installation().await;
    // Stores keep times to the microsecond.
    let created =
        jiff::Timestamp::from_microsecond(issuer.created_at.as_microsecond()).expect("in range");
    let unrecorded = IssuerSigningKey {
        issuer_id: issuer.id,
        // After the issuer's EdDSA and RS256 first keys.
        generation: 3,
        key_id: "unrecorded".into(),
        public_key: IssuerPublicKey::Ed25519([7; 32]),
        sealed_private_key: vec![7],
        created_at: created,
        published_at: None,
        activated_at: None,
    };
    storage
        .add_oidc_issuer_signing_key(
            &unrecorded,
            AuditEntry::system("test", "signing_key").into(),
        )
        .await
        .unwrap();
    let window = JwksCachePolicy::DEFAULT.publication_window();
    let first = created + window + jiff::SignedDuration::from_secs(10);
    let attempt = |now| {
        let storage = storage.clone();
        let keys = &keys;
        async move {
            keys.activate(
                admin,
                operation(storage.as_ref(), &uuid::Uuid::now_v7().to_string()).await,
                pb::ActivateKeyRequest {
                    issuer_handle: BASE.into(),
                    kid: "unrecorded".into(),
                },
                now,
            )
            .await
        }
    };
    for now in [first, first + jiff::SignedDuration::from_secs(60)] {
        match attempt(now).await {
            Err(SigningKeyError::TooEarly { not_before }) => {
                assert_eq!(not_before, first + window, "at {now}")
            }
            other => panic!("{other:?}"),
        }
    }
}

/// The public key of an issuer's key is its SubjectPublicKeyInfo in PEM, the
/// same key the JWKS publishes, Ed25519 or RSA; a kid of another issuer,
/// addressed through this one, is not found, and a member is not an
/// administrator.
/// Bug prevented: reading a neighbouring issuer's key through any handle.
#[tokio::test]
async fn a_public_key_is_read_only_through_its_issuer() {
    use base64::Engine as _;
    let (keys, admin, storage, issuers, issuer) = installation().await;
    let stored = issuers.keys(&issuer).await.unwrap()[0].clone();
    let read = |handle: &str, kid: &str| pb::GetPublicKeyRequest {
        issuer_handle: handle.into(),
        kid: kid.into(),
    };
    let answer = keys
        .public_key(admin, read(BASE, &stored.key_id))
        .await
        .unwrap();
    assert_eq!(answer.kid, stored.key_id);
    assert_eq!(answer.algorithm, "EdDSA");
    let body: String = answer
        .public_key_pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap();
    assert_eq!(der[..12], ED25519_SPKI_PREFIX);
    let IssuerPublicKey::Ed25519(ed25519) = &stored.public_key else {
        panic!("the first key is Ed25519");
    };
    assert_eq!(der[12..], ed25519[..]);
    assert!(
        answer
            .public_key_pem
            .starts_with("-----BEGIN PUBLIC KEY-----\n")
    );

    let rsa = issuers.keys(&issuer).await.unwrap()[1].clone();
    let answer = keys
        .public_key(admin, read(BASE, &rsa.key_id))
        .await
        .unwrap();
    assert_eq!(answer.algorithm, "RS256");
    let IssuerPublicKey::Rsa { modulus, exponent } = &rsa.public_key else {
        panic!("the second key is RSA");
    };
    let lines: Vec<&str> = answer.public_key_pem.lines().collect();
    // RFC 7468 §2: 64 characters per line but the last.
    assert!(
        lines[1..lines.len() - 2]
            .iter()
            .all(|line| line.len() == 64)
    );
    let body: String = lines
        .iter()
        .filter(|line| !line.starts_with("-----"))
        .copied()
        .collect();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap(),
        sid_crypto::rsa_key::rsa_public_key_spki(modulus, exponent).unwrap()
    );

    let other = sibling_issuer(storage.as_ref(), &issuer).await;
    let neighbour = issuers.keys(&other).await.unwrap()[0].key_id.clone();
    let through_base = keys.public_key(admin, read(BASE, &neighbour)).await;
    assert!(
        matches!(through_base, Err(SigningKeyError::KeyNotFound)),
        "{through_base:?}"
    );
    let own = keys
        .public_key(admin, read(&other.handle.to_string(), &neighbour))
        .await
        .unwrap();
    assert_eq!(own.kid, neighbour);

    let member = member(stored_profile(storage.as_ref(), "key_reader").await);
    let by_member = KeyAdministrator::administrator(&member);
    assert!(
        matches!(by_member, Err(SigningKeyError::Caller(_))),
        "{by_member:?}"
    );
}

/// A managing service's machine user administers the keys of the issuer its
/// signing-key API belongs to: it creates, reads and activates there, its
/// retried creation answers the first one, and another issuer of the
/// installation is not found for it, unchanged. Its commands are its own: the
/// administrator's same operation key is another command.
/// Bug prevented: a service admitted for one issuer rotating a sibling's
/// keys, or its retries answered from a Profile's records.
#[tokio::test]
async fn a_service_reaches_only_its_issuer() {
    let (keys, admin, storage, issuers, issuer) = installation().await;
    let other = sibling_issuer(storage.as_ref(), &issuer).await;
    let service = KeyAdministrator::Machine {
        machine: MachineUserId::generate(),
        issuer: issuer.id,
    };
    let key = "af0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01";
    let created = keys
        .create(
            service,
            operation(storage.as_ref(), key).await,
            eddsa_key(BASE),
        )
        .await
        .unwrap();
    assert_eq!(status(&created), pb::KeyStatus::Standby);
    let retried = keys
        .create(
            service,
            operation(storage.as_ref(), key).await,
            eddsa_key(BASE),
        )
        .await
        .unwrap();
    assert_eq!(retried, created);
    // The administrator naming the same key runs a command of its own.
    let by_admin = keys
        .create(
            admin,
            operation(storage.as_ref(), key).await,
            eddsa_key(BASE),
        )
        .await
        .unwrap();
    assert_ne!(by_admin.kid, created.kid);

    let public = keys
        .public_key(
            service,
            pb::GetPublicKeyRequest {
                issuer_handle: BASE.into(),
                kid: created.kid.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(public.kid, created.kid);
    let at = issuers.keys(&issuer).await.unwrap()[2]
        .published_at
        .unwrap()
        + JwksCachePolicy::DEFAULT.publication_window();
    let activated = keys
        .activate(
            service,
            operation(storage.as_ref(), "af0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02").await,
            pb::ActivateKeyRequest {
                issuer_handle: BASE.into(),
                kid: created.kid.clone(),
            },
            at,
        )
        .await
        .unwrap();
    assert_eq!(status(&activated), pb::KeyStatus::Active);

    // The sibling issuer is not found for it, whatever it asks, and keeps
    // its two first keys.
    let sibling = other.handle.to_string();
    let listed = keys
        .list(
            service,
            pb::ListKeysRequest {
                issuer_handle: sibling.clone(),
            },
        )
        .await;
    assert!(
        matches!(listed, Err(SigningKeyError::IssuerNotFound)),
        "{listed:?}"
    );
    let creation = keys
        .create(
            service,
            operation(storage.as_ref(), "af0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a03").await,
            eddsa_key(&sibling),
        )
        .await;
    assert!(
        matches!(creation, Err(SigningKeyError::IssuerNotFound)),
        "{creation:?}"
    );
    let sibling_key = issuers.keys(&other).await.unwrap()[0].key_id.clone();
    let activation = keys
        .activate(
            service,
            operation(storage.as_ref(), "af0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a04").await,
            pb::ActivateKeyRequest {
                issuer_handle: sibling,
                kid: sibling_key,
            },
            at,
        )
        .await;
    assert!(
        matches!(activation, Err(SigningKeyError::IssuerNotFound)),
        "{activation:?}"
    );
    assert_eq!(issuers.keys(&other).await.unwrap().len(), 2);
}

/// A change records its actual actor: the administrator's Profile, or the
/// managing service's machine user, never a substitute Profile.
/// Bug prevented: a service's rotation audited as nobody, or as a Profile
/// that did not act.
#[test]
fn a_change_is_audited_with_its_actor() {
    let profile = ProfileId::generate();
    let by_admin = KeyAdministrator::Profile(profile).audit("signing_key.create", "r".into());
    assert_eq!(by_admin.actor_id, profile.to_string());
    assert_eq!(by_admin.actor_type, ActorType::Admin);
    let machine = MachineUserId::generate();
    let by_service = KeyAdministrator::Machine {
        machine,
        issuer: sid_core::models::IssuerId::generate(),
    }
    .audit("signing_key.activate", "r".into());
    assert_eq!(by_service.actor_id, machine.to_string());
    assert_eq!(by_service.actor_type, ActorType::Machine);
}
