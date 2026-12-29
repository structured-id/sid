// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::auth::decision::tests::{ISSUER, ORDERS, SUBJECT, access_token, keypair, sign};
use crate::issuers::{IssuerRecord, ResourceRecord};

const ORIGIN: &str = "https://orders.example.com";
const PATH: &str = "/orders.v1.Orders/Cancel";
/// RFC 7638 thumbprint of the fixture proof key.
const FIXTURE_JKT: &str = "IzldvVrK202QRbmgX2y6_CaeNdfk9cCd6-2B-mLPdBA";

/// A secret file, removed when dropped.
struct Secret(std::path::PathBuf);

impl Secret {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("sid-auth-receiver-{}", uuid::Uuid::now_v7()));
        std::fs::write(&path, "receiver-secret").unwrap();
        Self(path)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

/// A receiver for Orders at [`ORIGIN`] whose authorization API cannot be
/// reached; Orders registered when `registered`.
struct Fixture {
    key: jsonwebtoken::EncodingKey,
    receiver: Receiver,
    _secret: Secret,
}

fn fixture_with(registered: bool) -> Fixture {
    let (key, public) = keypair();
    let resources = if registered {
        vec![ResourceRecord {
            issuer: ISSUER.into(),
            resource: ORDERS.into(),
            active: true,
            id: sid_core::models::ResourceId::generate(),
        }]
    } else {
        vec![]
    };
    let issuers = crate::test_issuers_with(
        vec![IssuerRecord {
            issuer: ISSUER.into(),
            keys: vec![(
                "k1".into(),
                sid_core::models::IssuerPublicKey::Ed25519(public),
            )],
        }],
        resources,
    );
    let secret = Secret::new();
    let checker = ClientCredential::checker(
        &sid_infra::client_credential::ClientCredentialConfig {
            issuer: ISSUER.into(),
            client_id: "orders-receiver".into(),
            authentication: sid_infra::client_credential::ClientAuthentication::ClientSecretBasic {
                secret_file: secret.0.display().to_string(),
            },
        },
        sid_infra::deadline::issuer(crate::test_channel()),
    )
    .unwrap();
    let receiver = Receiver::new(
        "orders",
        issuers,
        Target {
            issuer: ISSUER.into(),
            resource: ORDERS.into(),
        },
        ORIGIN,
        Arc::new(checker),
        crate::test_channel(),
    );
    Fixture {
        key,
        receiver,
        _secret: secret,
    }
}

fn fixture() -> Fixture {
    fixture_with(true)
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            http::HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

/// An Orders token bound to the fixture proof key.
fn bound_token(key: &jsonwebtoken::EncodingKey) -> String {
    let now = jiff::Timestamp::now().as_second();
    sign(
        key,
        "at+jwt",
        serde_json::json!({
            "sub": SUBJECT, "iss": ISSUER, "aud": [ORDERS], "client_id": "orders-console",
            "exp": now + 300, "iat": now, "auth_time": now,
            "acr": "urn:sid:acr:basic", "scope": "", "roles": "",
            "sid": "sess_orders", "jti": "tok_orders", "cnf": { "jkt": FIXTURE_JKT },
            "credential_kind": "delegated",
        }),
    )
}

/// The rule [`PATH`] declares: a delegated token, no scope required, the
/// ban decided for its object.
fn rule() -> AccessRule {
    AccessRule::protected(
        &[CredentialKind::Delegated],
        &[],
        Some(sid_infra::authn::access::Permission {
            action: "orders.cancel".into(),
            target: PermissionTarget::Object,
        }),
    )
}

/// A proof by the fixture key for `htm htu`, naming `token`.
fn proof(htm: &str, htu: &str, token: &str) -> String {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(serde_json::json!({
        "kty": "EC", "crv": "P-256",
        "x": "b0K7RgRe5HiYfkZuCqJFDTDaIAkBIkVOP3xIggAghyc",
        "y": "01y9J7CAYH9p1uB6va3wvUKXiyIlFK_fm2NJckH7xcQ",
    }))
    .unwrap();
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some("dpop+jwt".into());
    header.jwk = Some(jwk);
    let payload = serde_json::json!({
        "jti": uuid::Uuid::now_v7().to_string(), "htm": htm, "htu": htu,
        "iat": jiff::Timestamp::now().as_second(),
        "ath": sid_authn::dpop::access_token_hash(token),
    });
    let key = EncodingKey::from_ec_pem(include_bytes!(
        "../../../sid-authn/tests/fixtures/test_es256_private.pem"
    ))
    .unwrap();
    encode(&header, &payload, &key).unwrap()
}

async fn admit(f: &Fixture, method: http::Method, headers: &HeaderMap) -> Result<Admitted, Status> {
    f.receiver
        .admit(&method, PATH, headers, &rule(), "orders.cancel")
        .await
}

/// The reason a refusal carries.
fn reason(status: &Status) -> String {
    use tonic_types::StatusExt;
    status
        .get_details_error_info()
        .map(|info| info.reason)
        .unwrap_or_default()
}

fn assert_unauthenticated(result: Result<Admitted, Status>) {
    let status = result.expect_err("refused");
    assert_eq!(status.code(), tonic::Code::Unauthenticated, "{status:?}");
    assert_eq!(reason(&status), "TOKEN_INVALID");
}

/// A call without a token, or with a token that is not an access token of
/// the configured issuer for exactly this resource, is unauthenticated;
/// nothing about it reaches the authorization API.
#[tokio::test]
async fn a_call_without_a_token_for_this_resource_is_unauthenticated() {
    let f = fixture();
    let (stranger, _) = keypair();
    let bearer = |token: String| format!("Bearer {token}");
    assert_unauthenticated(admit(&f, http::Method::POST, &headers(&[])).await);
    for token in [
        // Another resource of the same issuer.
        access_token(&f.key, ISSUER, "https://wiki.example.com/", 300),
        // Expired.
        access_token(&f.key, ISSUER, ORDERS, -300),
        // Signed by a key the issuer does not publish.
        access_token(&stranger, ISSUER, ORDERS, 300),
        // Another issuer.
        access_token(&f.key, "https://other.example.com/i/x", ORDERS, 300),
    ] {
        assert_unauthenticated(
            admit(
                &f,
                http::Method::POST,
                &headers(&[("authorization", &bearer(token))]),
            )
            .await,
        );
    }
}

/// A token of this very issuer for exactly this resource, but of another
/// kind, is unauthenticated: an ID-token or installation-token form (`typ`
/// other than `at+jwt`, or none) and an access token naming no requesting
/// client (RFC 9068 §2.1, §2.2, §4). Each is refused before the
/// authorization API is asked, which answers nothing here.
#[tokio::test]
async fn a_token_of_another_kind_is_unauthenticated() {
    let f = fixture();
    let now = jiff::Timestamp::now().as_second();
    let claims = |client: bool| {
        let mut claims = serde_json::json!({
            "sub": SUBJECT, "iss": ISSUER, "aud": [ORDERS],
            "exp": now + 300, "iat": now, "auth_time": now,
            "acr": "urn:sid:acr:basic", "scope": "", "roles": "",
            "sid": "sess_orders", "jti": "tok_kind",
        });
        if client {
            claims["client_id"] = "orders-console".into();
        }
        claims
    };
    let unsigned_typ = {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some("k1".into());
        header.typ = None;
        jsonwebtoken::encode(&header, &claims(true), &f.key).unwrap()
    };
    for (kind, token) in [
        ("ID-token form", sign(&f.key, "JWT", claims(true))),
        ("no typ", unsigned_typ),
        (
            "logout token form",
            sign(&f.key, "logout+jwt", claims(true)),
        ),
        (
            "no requesting client",
            sign(&f.key, "at+jwt", claims(false)),
        ),
    ] {
        let status = admit(
            &f,
            http::Method::POST,
            &headers(&[("authorization", &format!("Bearer {token}"))]),
        )
        .await
        .expect_err(kind);
        assert_eq!(
            status.code(),
            tonic::Code::Unauthenticated,
            "{kind}: {status:?}"
        );
        assert_eq!(reason(&status), "TOKEN_INVALID", "{kind}");
    }
}

/// The credential's kind, as its issuer stated it, and its scopes bound
/// every call before the issuer is asked: a token without a stated kind, one
/// of a kind the method does not admit, and one without the required scope
/// are refused here; a token within the bound is asked about, which in this
/// fixture (authorization API unreachable) answers unavailable.
#[tokio::test]
async fn the_credentials_kind_and_scopes_bound_the_call() {
    let f = fixture();
    let now = jiff::Timestamp::now().as_second();
    let token = |kind: Option<&str>, scope: &str| {
        let mut claims = serde_json::json!({
            "sub": SUBJECT, "iss": ISSUER, "aud": [ORDERS], "client_id": "orders-console",
            "exp": now + 300, "iat": now, "auth_time": now,
            "acr": "urn:sid:acr:basic", "scope": scope, "roles": "",
            "sid": "sess_orders", "jti": uuid::Uuid::now_v7().to_string(),
        });
        if let Some(kind) = kind {
            claims["credential_kind"] = kind.into();
        }
        sign(&f.key, "at+jwt", claims)
    };
    let rule = AccessRule::protected(
        &[CredentialKind::Delegated],
        &["orders.write"],
        Some(sid_infra::authn::access::Permission {
            action: "orders.cancel".into(),
            target: PermissionTarget::Resource,
        }),
    );
    let call = |token: String| {
        let headers = headers(&[("authorization", &format!("Bearer {token}"))]);
        let receiver = &f.receiver;
        let rule = &rule;
        async move {
            receiver
                .admit(&http::Method::POST, PATH, &headers, rule, "orders.cancel")
                .await
        }
    };

    for (case, token, expected) in [
        (
            "no stated kind",
            token(None, "orders.write"),
            "INSUFFICIENT_PERMISSIONS",
        ),
        (
            "a client's own token",
            token(Some("client"), "orders.write"),
            "INSUFFICIENT_PERMISSIONS",
        ),
        (
            "without the scope",
            token(Some("delegated"), "orders.read"),
            "SCOPE_NOT_GRANTED",
        ),
    ] {
        let status = call(token).await.expect_err(case);
        assert_eq!(
            status.code(),
            tonic::Code::PermissionDenied,
            "{case}: {status:?}"
        );
        assert_eq!(reason(&status), expected, "{case}");
    }
    let asked = call(token(Some("delegated"), "orders.read orders.write"))
        .await
        .expect_err("the issuer is unreachable here");
    assert_eq!(asked.code(), tonic::Code::Unavailable, "{asked:?}");
}

/// gRPC is POST: a call by any other method is no call of this service.
#[tokio::test]
async fn a_call_other_than_post_is_unauthenticated() {
    let f = fixture();
    let bearer = format!("Bearer {}", access_token(&f.key, ISSUER, ORDERS, 300));
    assert_unauthenticated(
        admit(
            &f,
            http::Method::GET,
            &headers(&[("authorization", &bearer)]),
        )
        .await,
    );
}

/// A key-bound token needs one proof for this call: POST to the configured
/// origin plus the RPC path. A proof for another method or path, a bound
/// token sent as a bearer token, or a proof used twice is refused.
#[tokio::test]
async fn a_bound_token_needs_a_proof_for_this_call() {
    let f = fixture();
    let token = bound_token(&f.key);
    let dpop = format!("DPoP {token}");
    let uri = format!("{ORIGIN}{PATH}");
    for wrong in [
        proof("GET", &uri, &token),
        proof("POST", &format!("{ORIGIN}/orders.v1.Orders/Other"), &token),
        proof(
            "POST",
            &format!("https://elsewhere.example.com{PATH}"),
            &token,
        ),
    ] {
        assert_unauthenticated(
            admit(
                &f,
                http::Method::POST,
                &headers(&[("authorization", &dpop), ("dpop", &wrong)]),
            )
            .await,
        );
    }
    let right = proof("POST", &uri, &token);
    let bearer = format!("Bearer {token}");
    assert_unauthenticated(
        admit(
            &f,
            http::Method::POST,
            &headers(&[("authorization", &bearer), ("dpop", &right)]),
        )
        .await,
    );
    // The right proof gets past the sender check and fails only at the
    // unreachable issuer, which alone admits it once: the receiver neither
    // admits nor refuses it on its own, so its repeat is unavailable too.
    let call = headers(&[("authorization", &dpop), ("dpop", &right)]);
    for _ in 0..2 {
        let status = admit(&f, http::Method::POST, &call)
            .await
            .expect_err("no issuer");
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
    }
}

/// A valid token is admitted only on the authorization API's decision:
/// without an answer the call is unavailable, never served.
#[tokio::test]
async fn without_a_permission_decision_the_call_is_unavailable() {
    let f = fixture();
    let bearer = format!("Bearer {}", access_token(&f.key, ISSUER, ORDERS, 300));
    let status = admit(
        &f,
        http::Method::POST,
        &headers(&[("authorization", &bearer)]),
    )
    .await
    .expect_err("no PDP");
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
    assert_eq!(reason(&status), "DEPENDENCY_UNAVAILABLE");
}

/// A resource its issuer does not register opens nothing: every call is
/// unavailable, whatever token it carries.
#[tokio::test]
async fn an_unregistered_resource_opens_nothing() {
    let f = fixture_with(false);
    let bearer = format!("Bearer {}", access_token(&f.key, ISSUER, ORDERS, 300));
    let status = admit(
        &f,
        http::Method::POST,
        &headers(&[("authorization", &bearer)]),
    )
    .await
    .expect_err("no target");
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
}

/// The inner service, answering OK to whatever reaches it and counting
/// the calls.
#[derive(Clone, Default)]
struct Inner(Arc<std::sync::atomic::AtomicUsize>);

impl NamedService for Inner {
    const NAME: &'static str = "orders.v1.Orders";
}

impl Service<http::Request<Body>> for Inner {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Infallible>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Infallible>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Request<Body>) -> Self::Future {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::future::ready(Ok(Status::ok("").into_http()))
    }
}

/// The grpc-status of a response.
fn grpc_status(response: &http::Response<Body>) -> Option<tonic::Code> {
    response
        .headers()
        .get("grpc-status")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i32>().ok())
        .map(tonic::Code::from)
}

/// A path the service names no action for, and a call the receiver
/// refuses, never reach the service.
#[tokio::test]
async fn only_admitted_calls_reach_the_service() {
    let f = fixture();
    let inner = Inner::default();
    let reached = inner.0.clone();
    let mut rules = AccessRules::default();
    rules.insert(PATH, rule());
    let mut guarded = Guarded::new(inner, Arc::new(f.receiver), Arc::new(rules))
        .expect("every method declares its permission");
    let call = |path: &str| {
        http::Request::builder()
            .method(http::Method::POST)
            .uri(path)
            .body(Body::empty())
            .unwrap()
    };
    let unknown = guarded
        .call(call("/orders.v1.Orders/Unlisted"))
        .await
        .unwrap();
    assert_eq!(grpc_status(&unknown), Some(tonic::Code::Unimplemented));
    let refused = guarded.call(call(PATH)).await.unwrap();
    assert_eq!(grpc_status(&refused), Some(tonic::Code::Unauthenticated));
    assert_eq!(reached.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A handler served without the guard has no admitted call and refuses.
#[test]
fn a_handler_without_the_guard_refuses() {
    let request = tonic::Request::new(());
    let status = admitted(&request).expect_err("no admitted call");
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

/// An admitted call of `decision` for the fixture's resource.
fn admitted_call(resource: sid_core::models::ResourceId, decision: Decision) -> tonic::Request<()> {
    let mut request = tonic::Request::new(());
    request.extensions_mut().insert(Admitted {
        claims: ForwardAuthClaims {
            sub: SUBJECT.into(),
            iss: ISSUER.into(),
            exp: 4_102_444_800,
            iat: 0,
            auth_time: 0,
            acr: String::new(),
            scope: String::new(),
            roles: String::new(),
            sid: "s".into(),
            jti: "j".into(),
            email: None,
            name: None,
            preferred_username: None,
            groups: None,
            cnf: None,
            credential_kind: Some(sid_authn::jwt::IssuedCredential::Delegated),
        },
        resource,
        decision,
    });
    request
}

/// An object action the handler has not decided for its object gives out
/// no admitted call: a handler that forgets to name its target is refused,
/// never served on the token alone.
#[tokio::test]
async fn an_undecided_object_action_is_not_admitted() {
    let f = fixture();
    let resource = sid_core::models::ResourceId::generate();
    let request = admitted_call(resource, Decision::Pending(pending(f.receiver)));
    let status = admitted(&request).expect_err("undecided");
    assert_eq!(status.code(), tonic::Code::Internal, "{status:?}");
}

/// Only an undecided object action is decided for an object, and only for
/// a named one: a resource action already decided, and an empty object,
/// are wiring faults asked nothing.
#[tokio::test]
async fn only_an_undecided_object_action_is_decided_for_a_named_object() {
    let f = fixture();
    let resource = sid_core::models::ResourceId::generate();
    let mut decided = admitted_call(resource, Decision::Allowed);
    let status = authorize_object(&mut decided, "org:1")
        .await
        .expect_err("already decided");
    assert_eq!(status.code(), tonic::Code::Internal, "{status:?}");
    assert!(admitted(&decided).is_ok());

    let mut unnamed = admitted_call(resource, Decision::Pending(pending(f.receiver)));
    let status = authorize_object(&mut unnamed, "")
        .await
        .expect_err("no object");
    assert_eq!(status.code(), tonic::Code::Internal, "{status:?}");
    assert!(admitted(&unnamed).is_err());
    assert_eq!(
        unnamed.extensions().get::<Admitted>().unwrap().resource,
        resource
    );
}

/// The pending question of an object action at `receiver`.
fn pending(receiver: Receiver) -> Arc<PendingQuestion> {
    pending_with(receiver, false)
}

/// The pending question of an object action at `receiver`, its token found
/// current at admission when `current`.
fn pending_with(receiver: Receiver, current: bool) -> Arc<PendingQuestion> {
    Arc::new(PendingQuestion {
        receiver: Arc::new(receiver),
        action: "orders.cancel".into(),
        token: "t".into(),
        confirmation: None,
        current,
        until: admission_ends(),
    })
}

/// An owner is let through only on an owned-object action, whose admission
/// asked the issuer whether the token is current: on a plain object action,
/// which asked nothing yet, or an already decided one, letting an owner
/// through is a wiring fault and is refused.
#[tokio::test]
async fn only_an_owned_object_action_lets_its_owner_through() {
    let f = fixture();
    let resource = sid_core::models::ResourceId::generate();
    let mut owned = admitted_call(resource, Decision::Pending(pending_with(f.receiver, true)));
    allow_owner(&mut owned).expect("the owner of an owned object");
    assert!(admitted(&owned).is_ok());

    let f = fixture();
    let mut plain = admitted_call(resource, Decision::Pending(pending(f.receiver)));
    let status = allow_owner(&mut plain).expect_err("a plain object action");
    assert_eq!(status.code(), tonic::Code::Internal, "{status:?}");
    assert!(admitted(&plain).is_err());

    let mut decided = admitted_call(resource, Decision::Allowed);
    let status = allow_owner(&mut decided).expect_err("already decided");
    assert_eq!(status.code(), tonic::Code::Internal, "{status:?}");
}
