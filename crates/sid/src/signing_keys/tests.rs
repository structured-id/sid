use super::*;
use crate::test_support::{administrator, keys, member, operation, storage, stored_profile};
use sid_storage::sqlite::SqliteBackend;

/// The keys of a fresh installation with its base issuer, an administrator
/// of it, the store and the issuer's registry.
async fn installation() -> (
    SigningKeys,
    Caller,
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
    let admin = administrator(stored_profile(storage.as_ref(), "key_admin").await);
    let keys = SigningKeys::new(storage.clone(), issuers.clone(), JwksCachePolicy::DEFAULT);
    (keys, admin, storage, issuers, issuer)
}

/// The root-addressed base issuer, as its requests address it.
const BASE: &str = "";

fn status(key: &pb::SigningKey) -> pb::KeyStatus {
    pb::KeyStatus::try_from(key.status).unwrap()
}

/// A created key is Standby: listed and published, while the first key
/// keeps signing. A retried creation answers the same key and creates
/// nothing; a second creation while one waits is refused.
/// Bug prevented: a new key signing as soon as it is stored, or a retried
/// command leaving two waiting keys.
#[tokio::test]
async fn a_created_key_waits_and_a_retry_creates_nothing() {
    let (keys, admin, storage, issuers, issuer) = installation().await;
    let first = issuers.signer(&issuer).await.unwrap().jwks().keys[0]
        .kid
        .clone();
    let key = "6f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01";
    let created = keys
        .create(
            &admin,
            operation(storage.as_ref(), key).await,
            pb::CreateKeyRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(status(&created), pb::KeyStatus::Standby);
    assert_ne!(created.kid, first);

    let again = keys
        .create(
            &admin,
            operation(storage.as_ref(), key).await,
            pb::CreateKeyRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(again, created);
    let second = keys
        .create(
            &admin,
            operation(storage.as_ref(), "6f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02").await,
            pb::CreateKeyRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await;
    assert!(
        matches!(second, Err(SigningKeyError::StandbyExists)),
        "{second:?}"
    );

    let listed = keys
        .list(
            &admin,
            pb::ListKeysRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await
        .unwrap()
        .keys;
    assert_eq!(listed.len(), 2);
    assert_eq!(status(&listed[0]), pb::KeyStatus::Active);
    assert_eq!(listed[1], created);
    let signer = issuers.signer(&issuer).await.unwrap();
    assert_eq!(signer.jwks().keys.len(), 2, "the Standby key is published");
    let token = signer.sign(None, &serde_json::json!({"sub": "x"})).unwrap();
    let header = jsonwebtoken::decode_header(&token).unwrap();
    assert_eq!(header.kid.as_deref(), Some(first.as_str()));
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
            &admin,
            operation(storage.as_ref(), "7f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01").await,
            pb::CreateKeyRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await
        .unwrap();
    let published = issuers.keys(&issuer).await.unwrap()[1].created_at;
    let window = JwksCachePolicy::DEFAULT.publication_window();
    assert_eq!(window, jiff::SignedDuration::from_secs(4200));
    let activate = |kid: &str| pb::ActivateKeyRequest {
        issuer_handle: BASE.into(),
        kid: kid.into(),
    };

    let early = published + window - jiff::SignedDuration::from_secs(1);
    let refused = keys
        .activate(
            &admin,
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
        issuers
            .signer(&issuer)
            .await
            .unwrap()
            .sign(None, &serde_json::json!({}))
            .map(|t| { jsonwebtoken::decode_header(&t).unwrap().kid })
            .unwrap()
            .as_deref(),
        Some(first.as_str()),
        "a refused activation changed the signing key"
    );

    let key = "7f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a03";
    let at = published + window;
    let activated = keys
        .activate(
            &admin,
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
            &admin,
            pb::ListKeysRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await
        .unwrap()
        .keys;
    assert_eq!(status(&listed[0]), pb::KeyStatus::Passive);
    assert_eq!(status(&listed[1]), pb::KeyStatus::Active);
    let token = issuers
        .signer(&issuer)
        .await
        .unwrap()
        .sign(None, &serde_json::json!({}))
        .unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(&token).unwrap().kid,
        Some(created.kid.clone())
    );

    // A later rotation makes the key Passive; the retried command still
    // answers what it did.
    let next = keys
        .create(
            &admin,
            operation(storage.as_ref(), "7f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a04").await,
            pb::CreateKeyRequest {
                issuer_handle: BASE.into(),
            },
        )
        .await
        .unwrap();
    let later = issuers.keys(&issuer).await.unwrap()[2].created_at + window;
    keys.activate(
        &admin,
        operation(storage.as_ref(), "7f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a05").await,
        activate(&next.kid),
        later,
    )
    .await
    .unwrap();
    let retried = keys
        .activate(
            &admin,
            operation(storage.as_ref(), key).await,
            activate(&created.kid),
            later,
        )
        .await
        .unwrap();
    assert_eq!(retried, activated);
}

/// Only an installation administrator rotates keys, of an issuer this
/// installation has, and only a Standby key: a member, an unknown handle or
/// key, and the Active key are refused without effect.
#[tokio::test]
async fn rotation_is_refused_outside_its_authority_and_states() {
    let (keys, admin, storage, issuers, issuer) = installation().await;
    let member = member(stored_profile(storage.as_ref(), "key_member").await);
    let create = pb::CreateKeyRequest {
        issuer_handle: BASE.into(),
    };
    let by_member = keys
        .create(
            &member,
            operation(storage.as_ref(), "8f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01").await,
            create.clone(),
        )
        .await;
    assert!(
        matches!(by_member, Err(SigningKeyError::Caller(_))),
        "{by_member:?}"
    );
    let unknown = keys
        .create(
            &admin,
            operation(storage.as_ref(), "8f0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02").await,
            pb::CreateKeyRequest {
                issuer_handle: sid_core::models::IssuerHandle::generate().to_string(),
            },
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
                &admin,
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
    assert_eq!(issuers.keys(&issuer).await.unwrap().len(), 1);
}
