// SPDX-License-Identifier: AGPL-3.0-only
//! DPoP at the token endpoint (RFC 9449): the proof comes from the `DPoP`
//! header only, names the request as it was received (the REST request a
//! transcoder made the call from, or the gRPC call itself), a valid one binds
//! the issued access token to the key, and a refused one is reported as
//! `invalid_dpop_proof`.

use crate::common;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::TestServices;
use common::mock_storage::MockStorage;
use common::oauth_client::{authorize_code, code_exchange};
use common::{test_client, test_profile};
use sid_core::models::{DpopMode, DpopPolicy, OAuth2Client};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use tonic::{Code, Request};

/// The token endpoint of the installation's issuer, as its discovery
/// document advertises it: the `htu` a proof sent there names.
fn token_endpoint(svc: &TestServices) -> String {
    format!("{}/oauth2/token", svc.issuer.canonical_url)
}

/// The installation's public origin.
const ORIGIN: &str = "https://sid.example.com";

/// The token endpoint's RPC as a native gRPC client calls it: the `htu` its
/// proof names.
fn token_rpc() -> String {
    format!("{ORIGIN}/sid.v1.authn.AuthService/OAuth2Token")
}

/// `req` as the transcoder hands it over for a REST `POST` to the issuer's
/// token endpoint.
fn over_rest(svc: &TestServices, req: Request<OAuth2TokenRequest>) -> Request<OAuth2TokenRequest> {
    over_rest_as(svc, req, "POST")
}

fn over_rest_as(
    svc: &TestServices,
    mut req: Request<OAuth2TokenRequest>,
    method: &str,
) -> Request<OAuth2TokenRequest> {
    let path = token_endpoint(svc).strip_prefix(ORIGIN).unwrap().to_owned();
    req.extensions_mut()
        .insert(sid_infra::authn::resource::TranscodedRequest::new(
            method, path,
        ));
    req
}

/// JWK thumbprint of the test ES256 key.
const TEST_JKT: &str = "IzldvVrK202QRbmgX2y6_CaeNdfk9cCd6-2B-mLPdBA";

/// A DPoP proof for `POST htu`, signed with the test ES256 key.
fn proof(htu: &str) -> String {
    proof_for("POST", htu)
}

/// A DPoP proof for `htm htu`, signed with the test ES256 key.
fn proof_for(htm: &str, htu: &str) -> String {
    proof_made(htm, htu, 0)
}

/// A DPoP proof for `htm htu` made `seconds_ago`, signed with the test ES256
/// key.
fn proof_made(htm: &str, htu: &str, seconds_ago: i64) -> String {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "b0K7RgRe5HiYfkZuCqJFDTDaIAkBIkVOP3xIggAghyc",
        "y": "01y9J7CAYH9p1uB6va3wvUKXiyIlFK_fm2NJckH7xcQ",
    }))
    .unwrap();
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some("dpop+jwt".to_string());
    header.jwk = Some(jwk);
    let claims = serde_json::json!({
        "jti": uuid::Uuid::now_v7().to_string(),
        "htm": htm,
        "htu": htu,
        "iat": jiff::Timestamp::now().as_second() - seconds_ago,
    });
    let key = EncodingKey::from_ec_pem(include_bytes!(
        "../../sid-authn/tests/fixtures/test_es256_private.pem"
    ))
    .unwrap();
    encode(&header, &claims, &key).unwrap()
}

fn claims(token: &str) -> serde_json::Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

async fn services() -> (TestServices, String) {
    let profile = test_profile();
    let svc = TestServices::new(
        MockStorage::new()
            .with_client(test_client())
            .with_profile(profile.clone()),
    );
    let code = authorize_code(&svc, &profile).await;
    (svc, code)
}

fn with_dpop(mut req: Request<OAuth2TokenRequest>, proof: &str) -> Request<OAuth2TokenRequest> {
    req.metadata_mut().append("dpop", proof.parse().unwrap());
    req
}

/// A proof in the `DPoP` header binds the access token to its key, over
/// REST (naming the REST request) and over native gRPC (naming the RPC).
#[tokio::test]
async fn proof_in_header_binds_the_token() {
    let (svc, code) = services().await;
    let issued = svc
        .auth
        .o_auth2_token(with_dpop(
            over_rest(&svc, code_exchange(&svc, &code)),
            &proof(&token_endpoint(&svc)),
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(issued.token_type, "DPoP");
    assert_eq!(claims(&issued.access_token)["cnf"]["jkt"], TEST_JKT);

    let (svc, code) = services().await;
    let issued = svc
        .auth
        .o_auth2_token(with_dpop(code_exchange(&svc, &code), &proof(&token_rpc())))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(issued.token_type, "DPoP");
    assert_eq!(claims(&issued.access_token)["cnf"]["jkt"], TEST_JKT);
}

/// A proof names the request it was made for: a REST proof does not open a
/// gRPC call, an RPC proof does not open a REST request, and a proof for
/// another method does not open either (RFC 9449 §4.3 `htm`, `htu`).
#[tokio::test]
async fn a_proof_for_another_request_is_refused() {
    for (case, over_rest_method, proof) in [
        ("REST proof on gRPC", None, proof_for("POST", "REST")),
        ("RPC proof on REST", Some("POST"), proof(&token_rpc())),
        (
            "GET proof on REST POST",
            Some("POST"),
            proof_for("GET", "REST"),
        ),
        (
            "POST proof on REST GET",
            Some("GET"),
            proof_for("POST", "REST"),
        ),
    ] {
        let (svc, code) = services().await;
        let proof = proof.replace("REST", "unused");
        let rest_proof = |htm: &str| proof_for(htm, &token_endpoint(&svc));
        let proof = match case {
            "REST proof on gRPC" => rest_proof("POST"),
            "GET proof on REST POST" => rest_proof("GET"),
            "POST proof on REST GET" => rest_proof("POST"),
            _ => proof,
        };
        let req = code_exchange(&svc, &code);
        let req = match over_rest_method {
            Some(method) => over_rest_as(&svc, req, method),
            None => req,
        };
        let err = svc
            .auth
            .o_auth2_token(with_dpop(req, &proof))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument, "{case}");
    }
}

/// A proof names the endpoint it was made for: one for the issuer-less
/// root token endpoint does not open the issuer's (RFC 9449 §4.3 `htu`).
#[tokio::test]
async fn proof_for_the_root_endpoint_is_refused_at_the_issuers() {
    let (svc, code) = services().await;

    let err = svc
        .auth
        .o_auth2_token(with_dpop(
            over_rest(&svc, code_exchange(&svc, &code)),
            &proof("https://sid.example.com/oauth2/token"),
        ))
        .await
        .unwrap_err();

    assert_eq!(err.code(), Code::InvalidArgument);
}

/// The issuer's own native `Token` RPC as a gRPC client calls it: the `htu`
/// a proof sent there names.
fn provider_token_rpc() -> String {
    format!("{ORIGIN}/sid.v1.authn.OidcProviderService/Token")
}

/// The code exchange of `code` as the form the issuer's `Token` RPC takes,
/// called natively with `proof` in its `dpop` metadata.
async fn native_provider_token(
    svc: &TestServices,
    code: &str,
    proof: &str,
) -> Result<serde_json::Value, String> {
    use sid_proto::sid::v1::oidc_provider_service_server::OidcProviderService;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", common::oauth_client::REDIRECT_URI)
        .append_pair("client_id", "test-client")
        .append_pair("code_verifier", common::oauth_client::CODE_VERIFIER)
        .finish();
    let mut request = Request::new(ProtocolRequest {
        issuer_handle: svc.issuer.handle.to_string(),
        body: Some(sid_proto::google::api::HttpBody {
            content_type: "application/x-www-form-urlencoded".into(),
            data: form.into_bytes(),
            extensions: vec![],
        }),
    });
    request
        .metadata_mut()
        .append("dpop", proof.parse().unwrap());
    let provider = sid_server::grpc::oidc_provider_service::OidcProviderServiceImpl::new(
        svc.auth.clone(),
        svc.project.clone(),
        std::sync::Arc::new(None),
    );
    let answered = provider.token(request).await.map_err(|s| s.to_string())?;
    let body: serde_json::Value = serde_json::from_slice(&answered.get_ref().data).unwrap();
    match body.get("access_token") {
        Some(_) => Ok(body),
        None => Err(body.to_string()),
    }
}

// What is tested: a proof sent to the issuer's native `Token` RPC names
// that RPC, the request its entry received (RFC 9449 §4.3 `htu`), not the
// shared token handler it is passed on to; a proof naming that handler's
// RPC is a proof for another request.
// Bug prevented: the target taken from the internal handler's name, so a
// client naming the RPC it called was refused and one naming another RPC
// was accepted.
#[tokio::test]
async fn a_native_issuer_token_call_is_named_by_its_own_rpc() {
    let (svc, code) = services().await;
    let issued = native_provider_token(&svc, &code, &proof(&provider_token_rpc()))
        .await
        .expect("a proof naming the RPC called");
    assert_eq!(issued["token_type"], "DPoP");
    assert_eq!(
        claims(issued["access_token"].as_str().unwrap())["cnf"]["jkt"],
        TEST_JKT
    );

    let (svc, code) = services().await;
    let refused = native_provider_token(&svc, &code, &proof(&token_rpc()))
        .await
        .expect_err("a proof naming another RPC");
    assert!(refused.contains("invalid_dpop_proof"), "{refused}");
}

/// A client that states nothing about DPoP sends no proof and gets a Bearer
/// token bound to no key: the proof is its choice on each request.
#[tokio::test]
async fn without_a_proof_an_ordinary_client_gets_bearer() {
    let (svc, code) = services().await;

    let issued = svc
        .auth
        .o_auth2_token(code_exchange(&svc, &code))
        .await
        .unwrap()
        .into_inner();

    assert_eq!(issued.token_type, "Bearer");
    assert!(claims(&issued.access_token).get("cnf").is_none());
}

/// A `DPoP` header that is present and empty is a proof that does not
/// verify, not a request without one: an ordinary client gets no Bearer
/// token for it, and the refusal consumes nothing.
/// Bug prevented: an empty header read as absent and answered with Bearer.
#[tokio::test]
async fn an_empty_dpop_header_is_not_a_request_without_one() {
    let (svc, code) = services().await;
    let err = svc
        .auth
        .o_auth2_token(with_dpop(code_exchange(&svc, &code), ""))
        .await
        .expect_err("an empty DPoP header");
    assert_eq!(oauth_error(&err).as_deref(), Some("invalid_dpop_proof"));

    let issued = svc
        .auth
        .o_auth2_token(code_exchange(&svc, &code))
        .await
        .expect("the refused request consumed the code")
        .into_inner();
    assert_eq!(issued.token_type, "Bearer");
}

/// The services with the test client under the DPoP policy `dpop`, and an
/// authorization code for it.
async fn services_under(dpop: DpopPolicy) -> (TestServices, String) {
    let profile = test_profile();
    let svc = TestServices::new(
        MockStorage::new()
            .with_client(OAuth2Client {
                dpop,
                ..test_client()
            })
            .with_profile(profile.clone()),
    );
    let code = authorize_code(&svc, &profile).await;
    (svc, code)
}

fn mode(mode: DpopMode) -> DpopPolicy {
    DpopPolicy {
        mode,
        ..DpopPolicy::default()
    }
}

/// The OAuth `error` of a refused token request.
fn oauth_error(err: &tonic::Status) -> Option<String> {
    tonic_types::StatusExt::get_error_details(err)
        .error_info()
        .and_then(|info| info.metadata.get("oauthError").cloned())
}

/// A client whose issuer requires DPoP gets nothing without a proof, and the
/// refusal consumes nothing: the same code is then redeemed with a proof and
/// its token is bound. The requirement is the issuer's or the client's own
/// registered `dpop_bound_access_tokens` (RFC 9449 §5.2) alike.
/// Bug prevented: a client that must use DPoP issued a Bearer token.
#[tokio::test]
async fn a_required_proof_is_required() {
    for (case, policy) in [
        ("the issuer requires it", mode(DpopMode::Required)),
        (
            "the client registered it",
            DpopPolicy {
                client_bound: true,
                ..DpopPolicy::default()
            },
        ),
    ] {
        let (svc, code) = services_under(policy).await;
        let err = svc
            .auth
            .o_auth2_token(code_exchange(&svc, &code))
            .await
            .expect_err("a request without the required proof");
        assert_eq!(
            oauth_error(&err).as_deref(),
            Some("invalid_dpop_proof"),
            "{case}"
        );

        let issued = svc
            .auth
            .o_auth2_token(with_dpop(code_exchange(&svc, &code), &proof(&token_rpc())))
            .await
            .unwrap_or_else(|e| panic!("{case}: the refused request consumed the code: {e:?}"))
            .into_inner();
        assert_eq!(issued.token_type, "DPoP", "{case}");
        assert_eq!(claims(&issued.access_token)["cnf"]["jkt"], TEST_JKT);
    }
}

/// A client whose issuer turned DPoP off gets nothing for a request carrying
/// a proof: the proof is neither used nor dropped into a Bearer token, and
/// the refusal consumes nothing. Without a proof the client gets Bearer.
/// Bug prevented: a refused proof silently treated as absent.
#[tokio::test]
async fn a_proof_is_refused_while_dpop_is_off() {
    let (svc, code) = services_under(mode(DpopMode::Off)).await;
    let err = svc
        .auth
        .o_auth2_token(with_dpop(code_exchange(&svc, &code), &proof(&token_rpc())))
        .await
        .expect_err("a proof while DPoP is off");
    assert_eq!(oauth_error(&err).as_deref(), Some("invalid_dpop_proof"));

    let issued = svc
        .auth
        .o_auth2_token(code_exchange(&svc, &code))
        .await
        .expect("the refused request consumed the code")
        .into_inner();
    assert_eq!(issued.token_type, "Bearer");
    assert!(claims(&issued.access_token).get("cnf").is_none());
}

/// A client's proof age limit shortens what the issuer accepts from it: a
/// proof older than the limit is refused there and accepted from a client
/// without one, and a fresh proof passes the limit.
#[tokio::test]
async fn a_proof_older_than_the_clients_limit_is_refused() {
    let limited = DpopPolicy {
        proof_max_age: Some(10.try_into().unwrap()),
        ..DpopPolicy::default()
    };
    let (svc, code) = services_under(limited).await;
    let err = svc
        .auth
        .o_auth2_token(with_dpop(
            code_exchange(&svc, &code),
            &proof_made("POST", &token_rpc(), 30),
        ))
        .await
        .expect_err("a proof older than the client's limit");
    assert_eq!(oauth_error(&err).as_deref(), Some("invalid_dpop_proof"));
    let issued = svc
        .auth
        .o_auth2_token(with_dpop(code_exchange(&svc, &code), &proof(&token_rpc())))
        .await
        .expect("a fresh proof inside the limit")
        .into_inner();
    assert_eq!(issued.token_type, "DPoP");

    // The same age is inside the issuer's own window.
    let (svc, code) = services().await;
    let issued = svc
        .auth
        .o_auth2_token(with_dpop(
            code_exchange(&svc, &code),
            &proof_made("POST", &token_rpc(), 30),
        ))
        .await
        .expect("inside the issuer's window")
        .into_inner();
    assert_eq!(issued.token_type, "DPoP");
}

/// The binding of a public client's refresh token outlives the client's
/// settings: after its issuer turns DPoP off, the token already bound still
/// renews only with a proof for its key, and its tokens stay bound.
/// Bug prevented: turning DPoP off left a bound refresh token unusable, or
/// usable without its key.
#[tokio::test]
async fn a_bound_refresh_token_keeps_its_key_after_dpop_is_turned_off() {
    let (svc, code) = services().await;
    let issued = svc
        .auth
        .o_auth2_token(with_dpop(code_exchange(&svc, &code), &proof(&token_rpc())))
        .await
        .unwrap()
        .into_inner();
    let bound = issued.refresh_token.unwrap();

    let mut client = svc
        .storage
        .get_oauth2_client("test-client")
        .await
        .unwrap()
        .unwrap();
    client.dpop.mode = DpopMode::Off;
    assert!(
        svc.storage
            .update_oauth2_client(
                &client,
                sid_core::models::AuditEntry::system("test", "dpop off").into()
            )
            .await
            .unwrap()
    );

    let err = svc
        .auth
        .o_auth2_token(refresh(&svc, &bound))
        .await
        .expect_err("a bound refresh token without its key");
    assert_eq!(oauth_error(&err).as_deref(), Some("invalid_dpop_proof"));

    let renewed = svc
        .auth
        .o_auth2_token(with_dpop(refresh(&svc, &bound), &proof(&token_rpc())))
        .await
        .expect("a bound refresh token with its key")
        .into_inner();
    assert_eq!(renewed.token_type, "DPoP");
    assert_eq!(claims(&renewed.access_token)["cnf"]["jkt"], TEST_JKT);
}

/// A registered confidential client asking for its own token follows the
/// same policy as its code and refresh requests: required refuses a request
/// without a proof, off refuses one with a proof, and the default takes
/// either.
#[tokio::test]
async fn client_credentials_follow_the_clients_policy() {
    let service = |dpop: DpopPolicy| OAuth2Client {
        dpop,
        grant_types: vec!["client_credentials".into()],
        ..common::confidential_client()
    };
    let ask = |svc: &TestServices| {
        common::as_client(
            OAuth2TokenRequest {
                grant_type: "client_credentials".to_string(),
                issuer_handle: svc.issuer.handle.to_string(),
                ..Default::default()
            },
            common::CONFIDENTIAL_CLIENT,
            common::CONFIDENTIAL_SECRET,
        )
    };
    for (policy, without, with) in [
        (DpopPolicy::default(), Some("Bearer"), Some("DPoP")),
        (mode(DpopMode::Required), None, Some("DPoP")),
        (mode(DpopMode::Off), Some("Bearer"), None),
    ] {
        let svc = TestServices::new(MockStorage::new().with_client(service(policy)));
        for (request, expected) in [
            (ask(&svc), without),
            (with_dpop(ask(&svc), &proof(&token_rpc())), with),
        ] {
            let answered = svc.auth.o_auth2_token(request).await;
            match expected {
                Some(token_type) => assert_eq!(
                    answered
                        .unwrap_or_else(|e| panic!("{policy:?}: {e:?}"))
                        .into_inner()
                        .token_type,
                    token_type,
                    "{policy:?}"
                ),
                None => assert_eq!(
                    oauth_error(&answered.expect_err("refused by the policy")).as_deref(),
                    Some("invalid_dpop_proof"),
                    "{policy:?}"
                ),
            }
        }
    }
}

/// An approved device request of a client under `dpop`: the services and the
/// device's poll at the token endpoint.
async fn approved_device(
    dpop: DpopPolicy,
) -> (TestServices, impl Fn() -> Request<OAuth2TokenRequest>) {
    const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
    let profile = test_profile();
    let mut client = OAuth2Client {
        dpop,
        ..test_client()
    };
    client.grant_types.push(DEVICE_GRANT.into());
    let svc = TestServices::new(
        MockStorage::new()
            .with_client(client.clone())
            .with_profile(profile.clone()),
    );
    let issuer_handle = svc.issuer.handle.to_string();
    let started = svc
        .auth
        .start_device_authorization(Request::new(DeviceAuthorizationRequest {
            client_id: Some(client.client_id.clone()),
            scope: Some("openid".to_string()),
            issuer_handle: issuer_handle.clone(),
            ..Default::default()
        }))
        .await
        .expect("device authorization starts")
        .into_inner();
    let session = common::authenticated_session(&profile, sid_core::models::AuthLevel::Basic, 0);
    let bearer = common::stored_session_token(&svc, &profile, session).await;
    let mut approval = Request::new(SubmitDeviceUserCodeRequest {
        user_code: started.user_code,
        approve: true,
    });
    approval
        .metadata_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    svc.auth
        .submit_device_user_code(approval)
        .await
        .expect("the user approves");
    let poll = move || {
        Request::new(OAuth2TokenRequest {
            grant_type: DEVICE_GRANT.to_string(),
            device_code: Some(started.device_code.clone()),
            client_id: Some(client.client_id.clone()),
            issuer_handle: issuer_handle.clone(),
            ..Default::default()
        })
    };
    (svc, poll)
}

/// A device's poll follows its client's policy like the other grants. Under
/// a required proof a poll without one is refused and takes nothing, neither
/// the approved code nor its poll interval: the next poll, with a proof, gets
/// a token bound to its key. While DPoP is off a poll carrying a proof is
/// refused, and the next one without it gets Bearer.
/// Bug prevented: a client that must use DPoP issued a Bearer token through
/// the device authorization grant, its proof ignored.
#[tokio::test]
async fn the_device_grant_follows_the_clients_policy() {
    let (svc, poll) = approved_device(mode(DpopMode::Required)).await;
    let err = svc
        .auth
        .o_auth2_token(poll())
        .await
        .expect_err("a poll without the required proof");
    assert_eq!(oauth_error(&err).as_deref(), Some("invalid_dpop_proof"));
    let issued = svc
        .auth
        .o_auth2_token(with_dpop(poll(), &proof(&token_rpc())))
        .await
        .expect("the refused poll took the code or its interval")
        .into_inner();
    assert_eq!(issued.token_type, "DPoP");
    assert_eq!(claims(&issued.access_token)["cnf"]["jkt"], TEST_JKT);

    let (svc, poll) = approved_device(mode(DpopMode::Off)).await;
    let err = svc
        .auth
        .o_auth2_token(with_dpop(poll(), &proof(&token_rpc())))
        .await
        .expect_err("a proof while DPoP is off");
    assert_eq!(oauth_error(&err).as_deref(), Some("invalid_dpop_proof"));
    let issued = svc
        .auth
        .o_auth2_token(poll())
        .await
        .expect("the refused poll took the code or its interval")
        .into_inner();
    assert_eq!(issued.token_type, "Bearer");
    assert!(claims(&issued.access_token).get("cnf").is_none());
}

/// A proof for another endpoint is refused with `invalid_dpop_proof`.
#[tokio::test]
async fn invalid_proof_is_reported_as_invalid_dpop_proof() {
    let (svc, code) = services().await;

    let err = svc
        .auth
        .o_auth2_token(with_dpop(
            code_exchange(&svc, &code),
            &proof("https://sid.example.com/other"),
        ))
        .await
        .unwrap_err();

    assert_eq!(err.code(), Code::InvalidArgument);
    let details = tonic_types::StatusExt::get_error_details(&err);
    let info = details.error_info().expect("ErrorInfo");
    assert_eq!(
        info.metadata.get("oauthError").map(String::as_str),
        Some("invalid_dpop_proof")
    );
}

fn refresh(svc: &TestServices, token: &str) -> Request<OAuth2TokenRequest> {
    Request::new(OAuth2TokenRequest {
        grant_type: "refresh_token".to_string(),
        refresh_token: Some(token.to_string()),
        client_id: Some("test-client".to_string()),
        issuer_handle: svc.issuer.handle.to_string(),
        ..Default::default()
    })
}

/// A public client's refresh token obtained with DPoP is bound to the key:
/// without a proof for that key it is refused, with one it rotates, and the
/// new token stays bound (RFC 9449 §5).
#[tokio::test]
async fn refresh_token_is_bound_to_the_dpop_key() {
    let (svc, code) = services().await;
    let endpoint = token_endpoint(&svc);
    let issued = svc
        .auth
        .o_auth2_token(with_dpop(
            over_rest(&svc, code_exchange(&svc, &code)),
            &proof(&endpoint),
        ))
        .await
        .unwrap()
        .into_inner();
    let first = issued.refresh_token.unwrap();

    let err = svc
        .auth
        .o_auth2_token(refresh(&svc, &first))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    let details = tonic_types::StatusExt::get_error_details(&err);
    assert_eq!(
        details
            .error_info()
            .and_then(|i| i.metadata.get("oauthError"))
            .map(String::as_str),
        Some("invalid_dpop_proof")
    );

    let rotated = svc
        .auth
        .o_auth2_token(with_dpop(
            over_rest(&svc, refresh(&svc, &first)),
            &proof(&endpoint),
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rotated.token_type, "DPoP");

    let second = rotated.refresh_token.unwrap();
    let err = svc
        .auth
        .o_auth2_token(refresh(&svc, &second))
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        Code::InvalidArgument,
        "rotation dropped the binding"
    );
}

/// Replicas over one store and one shared cache (the test stack's Redis).
async fn replicas_over_redis() -> (TestServices, TestServices, sid_core::models::Profile) {
    let profile = test_profile();
    let svc = TestServices::with_cache(
        MockStorage::new()
            .with_client(test_client())
            .with_profile(profile.clone()),
        common::test_redis().await,
    );
    let other = svc.restarted().await;
    (svc, other, profile)
}

/// A proof is admitted once across replicas: sent to two replicas at once,
/// at most one admits it, and a replica started later refuses it too, so a
/// restart does not reopen its window (RFC 9449 §11.1).
#[tokio::test]
async fn a_proof_is_admitted_once_across_replicas() {
    let (a, b, profile) = replicas_over_redis().await;
    let proof = proof(&token_rpc());
    let first = code_exchange(&a, &authorize_code(&a, &profile).await);
    let second = code_exchange(&a, &authorize_code(&a, &profile).await);
    let (on_a, on_b) = tokio::join!(
        a.auth.o_auth2_token(with_dpop(first, &proof)),
        b.auth.o_auth2_token(with_dpop(second, &proof)),
    );
    let admitted = [&on_a, &on_b].iter().filter(|r| r.is_ok()).count();
    assert_eq!(admitted, 1, "{on_a:?} / {on_b:?}");

    let restarted = a.restarted().await;
    let third = code_exchange(&a, &authorize_code(&a, &profile).await);
    let err = restarted
        .auth
        .o_auth2_token(with_dpop(third, &proof))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

/// When a proof's single use cannot be recorded, nothing is issued and the
/// caller is told to retry: the proof itself was not found wrong.
#[tokio::test]
async fn without_the_replay_record_the_token_endpoint_is_unavailable() {
    let profile = test_profile();
    let svc = TestServices::new(
        MockStorage::new()
            .with_client(test_client())
            .with_profile(profile.clone()),
    );
    let code = authorize_code(&svc, &profile).await;
    svc.mock_storage.fail_admissions("dpop-jti");
    let err = svc
        .auth
        .o_auth2_token(with_dpop(code_exchange(&svc, &code), &proof(&token_rpc())))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable, "{err:?}");
}

/// More than one `DPoP` header is refused (RFC 9449 §4.3).
#[tokio::test]
async fn two_dpop_headers_are_refused() {
    let (svc, code) = services().await;
    let endpoint = token_endpoint(&svc);
    let req = with_dpop(
        with_dpop(code_exchange(&svc, &code), &proof(&endpoint)),
        &proof(&endpoint),
    );

    let err = svc.auth.o_auth2_token(req).await.unwrap_err();

    assert_eq!(err.code(), Code::InvalidArgument);
}
