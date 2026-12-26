use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use secrecy::ExposeSecret;
use sid_authn::federated_entry::{published_keys, published_metadata};
use sid_proto::sid::v1::{JsonWebKey, OAuth2TokenResponse, ProviderMetadata};
use tonic::Status;

use super::*;
use crate::grpc_error::ErrorReason;
use crate::peer::tests::{Encoded, HANDLE, Installation, nobody, stated};

fn client_of(issuer: String) -> TrustedIssuer {
    TrustedIssuer {
        issuer,
        client_id: "site client".into(),
        client_secret: SecretString::from("s:cret".to_owned()),
    }
}

const CODE: EntryCode<'static> = EntryCode {
    code: "the-code",
    redirect_uri: "https://b.sid.example.com/callback",
    code_verifier: "the-verifier",
};

fn an_ed25519_key(kid: &str) -> JsonWebKey {
    JsonWebKey {
        kty: "OKP".into(),
        r#use: "sig".into(),
        alg: "EdDSA".into(),
        kid: kid.into(),
        crv: Some("Ed25519".into()),
        x: Some("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into()),
        ..Default::default()
    }
}

// The code is redeemed once, as the registered client, at the issuer that
// issued it, with everything the issuer checks it against. Bug prevented: a
// redemption without its PKCE verifier or under another issuer's handle.
#[tokio::test]
async fn a_code_is_redeemed_as_the_client_at_its_issuer() {
    let served = Installation::answering(|_| {
        Ok(OAuth2TokenResponse {
            id_token: Some("a.b.c".into()),
            ..Default::default()
        })
    })
    .await;
    let answered = Peers::default()
        .redeem(&client_of(served.issuer()), &CODE)
        .await;
    assert!(
        matches!(&answered, Redemption::Answered(token) if token.expose_secret() == "a.b.c"),
        "{answered:?}"
    );
    let call = served.only_call();
    assert!(
        call.path.starts_with(&format!("/i/{HANDLE}/api/"))
            && call.path.ends_with(".AuthService/OAuth2Token"),
        "{}",
        call.path
    );
    // RFC 6749 §2.3.1: the id and the secret are form-urlencoded first.
    assert_eq!(
        call.authorization.as_deref(),
        Some(format!("Basic {}", STANDARD.encode("site+client:s%3Acret")).as_str())
    );
    let request: OAuth2TokenRequest = call.message();
    assert_eq!(request.grant_type, "authorization_code");
    assert_eq!(request.code.as_deref(), Some(CODE.code));
    assert_eq!(request.redirect_uri.as_deref(), Some(CODE.redirect_uri));
    assert_eq!(request.code_verifier.as_deref(), Some(CODE.code_verifier));
    assert_eq!(request.issuer_handle, HANDLE);
}

// Only a refusal the issuer states ends the code; a limit, a failure or a
// status of something in front of it leaves its outcome unknown, and only a
// call that never left leaves it unspent. Bug prevented: any
// RESOURCE_EXHAUSTED read as a refusal, though the transport answers it
// (HTTP/2 ENHANCE_YOUR_CALM) without the issuer deciding anything.
#[tokio::test]
async fn a_failed_redemption_reads_by_what_is_known_of_the_code() {
    for (answered, refused) in [
        (stated(ErrorReason::InvalidFieldValue), true),
        (stated(ErrorReason::AuthenticationFailed), true),
        (stated(ErrorReason::RateLimitExceeded), false),
        (Status::resource_exhausted("calm down"), false),
        (Status::unavailable("away"), false),
        (Status::not_found("no route"), false),
    ] {
        let served = Installation::answering({
            let answered = answered.clone();
            move |_| Err::<OAuth2TokenResponse, _>(answered.clone())
        })
        .await;
        let read = Peers::default()
            .redeem(&client_of(served.issuer()), &CODE)
            .await;
        if refused {
            assert!(matches!(read, Redemption::Refused(_)), "{read:?}");
        } else {
            assert!(matches!(read, Redemption::Unknown(_)), "{read:?}");
        }
        served.only_call();
    }

    let unsent = Peers::default()
        .redeem(&client_of(nobody().await), &CODE)
        .await;
    assert!(matches!(unsent, Redemption::NotSent(_)), "{unsent:?}");

    let served = Installation::answering(|_| Ok(OAuth2TokenResponse::default())).await;
    let tokenless = Peers::default()
        .redeem(&client_of(served.issuer()), &CODE)
        .await;
    assert!(matches!(tokenless, Redemption::NoIdToken), "{tokenless:?}");
}

// An issuer's metadata and signing keys are read at its own address, and
// only under its own identifier.
#[tokio::test]
async fn an_issuers_metadata_and_keys_are_read_at_its_address() {
    let served = Installation::answering(|call| {
        // Each answer in its own method's type, at one server.
        Ok(if call.path.ends_with("/GetJwks") {
            Encoded::of(&JsonWebKeySet {
                keys: vec![an_ed25519_key("k1"), an_ed25519_key("k2")],
            })
        } else {
            let request: IssuerHandleRequest = call.message();
            Encoded::of(&ProviderMetadata {
                issuer: format!("https://sid.example.com/i/{}", request.issuer_handle),
                authorization_endpoint: "https://sid.example.com/authorize".into(),
                id_token_signing_alg_values_supported: vec!["EdDSA".into()],
                ..Default::default()
            })
        })
    })
    .await;
    let peers = Peers::default();
    let metadata = peers.metadata(&served.issuer()).await.unwrap();
    assert_eq!(
        metadata.issuer,
        format!("https://sid.example.com/i/{HANDLE}")
    );
    assert_eq!(
        metadata.authorization_endpoint,
        "https://sid.example.com/authorize"
    );
    assert_eq!(metadata.id_token_algorithms, ["EdDSA"]);
    let keys = peers.keys(&served.issuer()).await.unwrap();
    assert!(keys.find("k1").is_some() && keys.find("k2").is_some());

    // It names another issuer than the address asked.
    assert!(published_metadata(&peers, &served.issuer()).await.is_err());
    assert!(published_keys(&peers, &served.issuer()).await.is_err());
}

// Each published key keeps the members of its kind; one that is not a key of
// its kind is passed over and leaves the others usable (RFC 7517 §5).
#[test]
fn a_published_key_set_reads_by_its_keys() {
    let rsa = JsonWebKey {
        kty: "RSA".into(),
        r#use: "sig".into(),
        alg: "RS256".into(),
        kid: "r1".into(),
        n: Some("AQAB".into()),
        e: Some("AQAB".into()),
        ..Default::default()
    };
    let read = key_set(JsonWebKeySet {
        keys: vec![rsa.clone(), an_ed25519_key("k1")],
    })
    .unwrap();
    assert_eq!(read.keys.len(), 2);
    assert!(matches!(
        read.find("r1").unwrap().algorithm,
        jsonwebtoken::jwk::AlgorithmParameters::RSA(_)
    ));
    let mut incomplete = rsa;
    incomplete.n = None;
    let read = key_set(JsonWebKeySet {
        keys: vec![incomplete, an_ed25519_key("k1")],
    })
    .unwrap();
    assert!(read.find("k1").is_some());
    assert!(!matches!(
        read.find("r1").map(|key| &key.algorithm),
        Some(jsonwebtoken::jwk::AlgorithmParameters::RSA(_))
    ));
}
