// SPDX-License-Identifier: AGPL-3.0-only
//! Planned rotation of an issuer's token-signing key across two replicas of
//! one installation: the
//! published key set each replica serves and the tokens each replica issues
//! are checked apart, before and after the activation, with the replicas'
//! signers already warm.

use crate::common;

use base64::Engine;
use common::TestServices;
use common::mock_storage::MockStorage;
use sid_core::models::ProfileId;
use sid_proto::google::api::HttpBody;
use sid_proto::sid::v1::admin::key_service_server::KeyService;
use sid_proto::sid::v1::admin::{self as pb};
use sid_proto::sid::v1::oidc_provider_service_server::OidcProviderService;
use sid_proto::sid::v1::{IssuerHandleRequest, ProtocolRequest};
use sid_server::grpc::key_service::KeyServiceImpl;
use sid_server::grpc::oidc_provider_service::OidcProviderServiceImpl;
use tonic::{Code, Request};

const SECRET: &str = "rotation-client-secret";

/// A confidential client `service` registered for HTTP Basic with the
/// client_credentials grant.
fn service_client() -> sid_core::models::OAuth2Client {
    let mut client = common::test_client();
    client.client_id = "service".into();
    client.client_secret_hash = Some(
        sid_authn::oauth2::OAuth2Server::hash_client_secret(SECRET)
            .unwrap()
            .into_bytes(),
    );
    client.token_endpoint_auth_method =
        sid_core::models::TokenEndpointAuthMethod::ClientSecretBasic;
    client.grant_types = vec!["client_credentials".into()];
    client
}

fn provider(svc: &TestServices) -> OidcProviderServiceImpl {
    OidcProviderServiceImpl::new(svc.auth.clone(), svc.project.clone(), Arc::new(None))
}

use std::sync::Arc;

fn keys_of(svc: &TestServices) -> KeyServiceImpl {
    KeyServiceImpl::new(
        svc.storage.clone(),
        svc.issuers.clone(),
        svc.jwt.shared_verifier(),
        svc.revocation_cache.clone(),
    )
}

/// The key IDs of the key set `svc` serves for its issuer, and the cache
/// header it serves them with.
async fn served_kids(svc: &TestServices) -> (Vec<String>, String) {
    let response = provider(svc)
        .get_jwks(Request::new(IssuerHandleRequest {
            issuer_handle: svc.issuer.handle.to_string(),
        }))
        .await
        .unwrap();
    let header = response
        .metadata()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    // A key set has no order (RFC 7517 §5).
    let mut kids: Vec<String> = response
        .into_inner()
        .keys
        .into_iter()
        .map(|k| k.kid)
        .collect();
    kids.sort();
    (kids, header)
}

/// An access token `svc` issues to the client through its token endpoint.
async fn issued(svc: &TestServices) -> String {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .finish();
    let mut request = Request::new(ProtocolRequest {
        issuer_handle: svc.issuer.handle.to_string(),
        body: Some(HttpBody {
            content_type: "application/x-www-form-urlencoded".into(),
            data: form.into_bytes(),
            extensions: vec![],
        }),
    });
    let credentials = base64::engine::general_purpose::STANDARD.encode(format!("service:{SECRET}"));
    request.metadata_mut().insert(
        "authorization",
        format!("Basic {credentials}").parse().unwrap(),
    );
    let answered = provider(svc).token(request).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&answered.get_ref().data).unwrap();
    body["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("an access token: {body}"))
        .to_owned()
}

fn kid_of(token: &str) -> String {
    jsonwebtoken::decode_header(token).unwrap().kid.unwrap()
}

/// `message` as the administrator `token` sends it, keyed by `key`.
fn as_caller<T>(message: T, token: &str, key: &str) -> Request<T> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    common::name_command(request.metadata_mut(), key);
    request
}

/// A Standby key created on one replica is published by both at once, while
/// both keep signing with the first key; a creation retried after a lost reply
/// answers the same key, and a second prepared key may wait beside it.
/// Activation is refused until the key has been published for the served
/// cache lifetime, then both replicas sign with the key named by kid; a token
/// issued before still verifies on either, and another issuer of the
/// installation keeps its own key, whose public half is not read through this
/// issuer. Only an administrator creates or activates.
/// Bug prevented: replicas signing with a key relying parties do not hold
/// yet, a warm replica continuing with the old key after activation, or a
/// rotation reaching a sibling issuer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotation_reaches_both_replicas_at_activation_only() {
    let (a, b) = TestServices::replicas(MockStorage::new().with_client(service_client())).await;
    let sibling = sid_authn::issuer::ensure_local_issuer(
        a.storage.as_ref(),
        common::test_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        sid_core::models::OrgId::generate(),
    )
    .await
    .unwrap();
    let sibling_kid = a.issuers.keys(&sibling).await.unwrap()[0].key_id.clone();
    // The issuer's RS256 key, published from the start beside the first key.
    let rsa = a.issuers.keys(&a.issuer).await.unwrap()[1].key_id.clone();

    // Both replicas warm, on the first key.
    let before_a = issued(&a).await;
    let before_b = issued(&b).await;
    let first = kid_of(&before_a);
    assert_eq!(kid_of(&before_b), first);
    let mut initial = vec![first.clone(), rsa.clone()];
    initial.sort();
    for svc in [&a, &b] {
        let (kids, header) = served_kids(svc).await;
        assert_eq!(kids, initial);
        assert_eq!(header, sid_authn::issuer::JwksCachePolicy::DEFAULT.header());
    }

    let admin = common::issue_admin_token(&a.jwt, ProfileId::generate());
    let member = common::issue_token(
        &a.jwt,
        &sid_core::models::Profile::new(Some("member")),
        &["openid".to_string()],
    );
    let handle = a.issuer.handle.to_string();
    let create = pb::CreateKeyRequest {
        issuer_handle: handle.clone(),
        algorithm: "EdDSA".into(),
    };
    let refused = keys_of(&a)
        .create_key(as_caller(
            create.clone(),
            &member,
            "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01",
        ))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied);

    let standby = keys_of(&a)
        .create_key(as_caller(
            create.clone(),
            &admin,
            "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(standby.status, pb::KeyStatus::Standby as i32);
    // The reply lost, the command is retried on the other replica: the same
    // key, nothing created.
    let retried = keys_of(&b)
        .create_key(as_caller(
            create.clone(),
            &admin,
            "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(retried, standby);
    // A second prepared key, created on the other replica.
    let spare = keys_of(&b)
        .create_key(as_caller(
            create,
            &admin,
            "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a06",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(spare.status, pb::KeyStatus::Standby as i32);
    let mut all = vec![
        first.clone(),
        rsa.clone(),
        standby.kid.clone(),
        spare.kid.clone(),
    ];
    all.sort();
    // Published by both at once; signing on both is unchanged.
    for svc in [&a, &b] {
        assert_eq!(served_kids(svc).await.0, all);
        assert_eq!(kid_of(&issued(svc).await), first);
    }
    // Either replica reads a prepared key's public half through its issuer.
    let public = keys_of(&b)
        .get_public_key(as_caller(
            pb::GetPublicKeyRequest {
                issuer_handle: handle.clone(),
                kid: spare.kid.clone(),
            },
            &admin,
            "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a07",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(public.kid, spare.kid);
    assert!(
        public
            .public_key_pem
            .starts_with("-----BEGIN PUBLIC KEY-----")
    );
    let neighbour = keys_of(&b)
        .get_public_key(as_caller(
            pb::GetPublicKeyRequest {
                issuer_handle: handle.clone(),
                kid: sibling_kid.clone(),
            },
            &admin,
            "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a08",
        ))
        .await
        .unwrap_err();
    assert_eq!(neighbour.code(), Code::NotFound);

    // Too early on the other replica: refused with when it may be, and the
    // first key keeps signing.
    let activate = pb::ActivateKeyRequest {
        issuer_handle: handle.clone(),
        kid: standby.kid.clone(),
    };
    let early = keys_of(&b)
        .activate_key(as_caller(
            activate.clone(),
            &admin,
            "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a03",
        ))
        .await
        .unwrap_err();
    assert_eq!(early.code(), Code::FailedPrecondition);
    assert!(
        format!("{early:?}").contains("SIGNING_KEY_NOT_YET_PUBLISHED"),
        "{early:?}"
    );
    assert_eq!(kid_of(&issued(&a).await), first);

    // At the window's end, through the same command on replica b with the
    // clock moved there.
    let published = a.issuers.keys(&a.issuer).await.unwrap()[2]
        .published_at
        .expect("the creation recorded the publication");
    let at = published + sid_authn::issuer::JwksCachePolicy::DEFAULT.publication_window();
    let caller = sid_infra::authn::caller::authenticate(
        &as_caller((), &admin, "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a04"),
        b.jwt.verifier(),
        &b.revocation_cache,
    )
    .await
    .unwrap();
    let operation = sid_infra::authn::operation::context(&as_caller(
        (),
        &admin,
        "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a04",
    ))
    .unwrap();
    let activated = sid::signing_keys::SigningKeys::new(
        b.storage.clone(),
        b.issuers.clone(),
        sid_authn::issuer::JwksCachePolicy::DEFAULT,
    )
    .activate(
        sid::signing_keys::KeyAdministrator::administrator(&caller).unwrap(),
        operation,
        activate,
        at,
    )
    .await
    .unwrap();
    assert_eq!(activated.status, pb::KeyStatus::Active as i32);

    // Both warm replicas now sign with the key named by kid and still publish
    // every key; the earlier tokens verify on either.
    for svc in [&a, &b] {
        assert_eq!(kid_of(&issued(svc).await), standby.kid);
        assert_eq!(served_kids(svc).await.0, all);
        let verifier = svc.issuers.verifier(&svc.issuer).await.unwrap();
        for token in [&before_a, &before_b] {
            verifier.validate_access_token(token).unwrap();
        }
        assert_eq!(verifier.issuer(), a.issuer.canonical_url);
    }
    let listed = keys_of(&a)
        .list_keys(as_caller(
            pb::ListKeysRequest {
                issuer_handle: handle.clone(),
            },
            &admin,
            "9a0c2c5e-0f0b-4a55-9d54-6d2d3a0c1a05",
        ))
        .await
        .unwrap()
        .into_inner()
        .keys;
    // The former EdDSA key verifies only; the RS256 key keeps signing ID
    // tokens.
    assert_eq!(listed[0].status, pb::KeyStatus::Passive as i32);
    assert_eq!(listed[1].status, pb::KeyStatus::Active as i32);
    assert_eq!(listed[2].status, pb::KeyStatus::Active as i32);
    assert_eq!(listed[3].status, pb::KeyStatus::Standby as i32);

    // The sibling issuer keeps its own two first keys.
    let sibling_signer = b.issuers.signer(&sibling).await.unwrap();
    assert_eq!(sibling_signer.jwks().keys.len(), 2);
    assert!(
        sibling_signer
            .jwks()
            .keys
            .iter()
            .any(|key| key.kid() == sibling_kid)
    );
}
