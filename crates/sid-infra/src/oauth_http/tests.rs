use super::*;
use crate::grpc_error::{ApiError, ErrorReason};

fn body(content_type: &str, data: &str) -> HttpBody {
    HttpBody {
        content_type: content_type.into(),
        data: data.as_bytes().to_vec(),
        extensions: Vec::new(),
    }
}

/// A POSTed authorization form gives the request its GET form gives, field
/// for field: `acr_values`, `request_uri` and the sign-in entry included,
/// every `resource` value in order, and a `sign_in` this issuer does not
/// know as no choice. Bug prevented: one issuer dropping parameters its GET
/// form carries, so the same request behaves differently by method.
#[test]
fn a_posted_authorization_form_is_the_get_request() {
    let mut form = Form::parse(Some(&body(
        "application/x-www-form-urlencoded",
        "response_type=code&client_id=app&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb\
         &scope=openid&state=s&code_challenge=c&code_challenge_method=S256&nonce=n\
         &acr_values=urn%3Asid%3Aacr%3Astandard&resource=https%3A%2F%2Fa.example\
         &resource=https%3A%2F%2Fb.example&prompt=login&max_age=60\
         &request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aref&sign_in=SIGN_IN_ENTRY_AUTHORITY\
         &claims=%7B%22id_token%22%3A%7B%7D%7D&invite=CODE&invitation=REF",
    )))
    .unwrap();
    let request = authorize_request(&mut form, "h".into()).unwrap();
    assert_eq!(
        request,
        sid_proto::sid::v1::OAuth2AuthorizeRequest {
            client_id: "app".into(),
            redirect_uri: "https://app.example.com/cb".into(),
            response_type: "code".into(),
            scope: Some("openid".into()),
            state: Some("s".into()),
            code_challenge: Some("c".into()),
            code_challenge_method: Some("S256".into()),
            nonce: Some("n".into()),
            acr_values: Some("urn:sid:acr:standard".into()),
            issuer_handle: "h".into(),
            resource: vec!["https://a.example".into(), "https://b.example".into()],
            prompt: Some("login".into()),
            max_age: Some(60),
            request_uri: Some("urn:ietf:params:oauth:request_uri:ref".into()),
            sign_in: Some(sid_proto::sid::v1::SignInEntry::Authority as i32),
            claims: Some(r#"{"id_token":{}}"#.into()),
            invite: Some("CODE".into()),
            invitation: Some("REF".into()),
        }
    );
    let mut unknown = Form::parse(Some(&body(
        "application/x-www-form-urlencoded",
        "client_id=app&sign_in=SOMEWHERE",
    )))
    .unwrap();
    assert_eq!(
        authorize_request(&mut unknown, "h".into()).unwrap().sign_in,
        None
    );
    let mut malformed = Form::parse(Some(&body(
        "application/x-www-form-urlencoded",
        "client_id=app&max_age=ten",
    )))
    .unwrap();
    assert_eq!(
        authorize_request(&mut malformed, "h".into()),
        Err(MalformedMaxAge)
    );
}

fn status_code(response: &Response<HttpBody>) -> &str {
    response
        .metadata()
        .get("x-http-code")
        .unwrap()
        .to_str()
        .unwrap()
}

fn json_body(response: &Response<HttpBody>) -> serde_json::Value {
    serde_json::from_slice(&response.get_ref().data).unwrap()
}

fn refused(error: &str) -> Status {
    ApiError::new(ErrorReason::InvalidFieldValue, "refused")
        .with_metadata("oauthError", error)
        .into()
}

/// The form is read whatever the media type's case and parameters; values
/// are decoded, and an empty value counts as omitted (RFC 6749 §3.2).
#[test]
fn test_form_parses_the_urlencoded_body() {
    let mut form = Form::parse(Some(&body(
        "Application/X-WWW-Form-Urlencoded; charset=UTF-8",
        "grant_type=client_credentials&scope=a+b%21&client_id=",
    )))
    .unwrap();
    assert_eq!(
        form.take("grant_type").as_deref(),
        Some("client_credentials")
    );
    assert_eq!(form.take("scope").as_deref(), Some("a b!"));
    assert_eq!(form.take("client_id"), None);
    assert_eq!(form.take("absent"), None);
    assert!(Form::parse(Some(&body("application/x-www-form-urlencoded", ""))).is_ok());
}

/// Another content type, no body at all, or a repeated parameter is refused.
#[test]
fn test_form_refuses_what_is_not_the_form() {
    assert!(Form::parse(None).is_err());
    assert!(Form::parse(Some(&body("application/json", "{}"))).is_err());
    assert!(Form::parse(Some(&body("", "a=b"))).is_err());
    assert!(
        Form::parse(Some(&body(
            "application/x-www-form-urlencoded",
            "scope=a&scope=b"
        )))
        .is_err()
    );
}

/// The token exchange `audience` may repeat (RFC 8693 §2.1) like `resource`:
/// every value reaches the grant, which refuses distinct ones itself.
#[test]
fn test_form_keeps_every_audience() {
    let mut form = Form::parse(Some(&body(
        "application/x-www-form-urlencoded",
        "audience=https%3A%2F%2Fa.example%2F&audience=https%3A%2F%2Fb.example%2F",
    )))
    .unwrap();
    assert_eq!(
        form.take_all("audience"),
        vec!["https://a.example/", "https://b.example/"]
    );
}

/// `resource` may repeat (RFC 8707 §2); its values are kept in order,
/// empty ones dropped, and taking it again yields nothing.
#[test]
fn test_form_keeps_every_resource() {
    let mut form = Form::parse(Some(&body(
        "application/x-www-form-urlencoded",
        "resource=https%3A%2F%2Fa.example%2F&scope=x&resource=&resource=https%3A%2F%2Fb.example%2F",
    )))
    .unwrap();
    assert_eq!(
        form.take_all("resource"),
        vec!["https://a.example/", "https://b.example/"]
    );
    assert!(form.take_all("resource").is_empty());
    assert_eq!(form.take("scope").as_deref(), Some("x"));
    assert!(form.take_all("absent").is_empty());
}

/// An answer carries its status, its JSON and `no-store` (RFC 6749 §5.1).
#[test]
fn test_json_answer() {
    let response = json(200, &serde_json::json!({ "active": false }));
    assert_eq!(status_code(&response), "200");
    assert_eq!(response.get_ref().content_type, "application/json");
    assert_eq!(
        response.metadata().get("cache-control").unwrap(),
        "no-store"
    );
    assert_eq!(response.metadata().get("pragma").unwrap(), "no-cache");
    assert_eq!(json_body(&response), serde_json::json!({ "active": false }));
}

/// A refusal's `oauthError` is the answer's `error`, with status 400.
#[test]
fn test_refusal_uses_the_oauth_error() {
    let response = refusal(&refused("invalid_grant"), false, "realm");
    assert_eq!(status_code(&response), "400");
    let body = json_body(&response);
    assert_eq!(body["error"], "invalid_grant");
    assert_eq!(body["error_description"], "refused");
    assert!(response.metadata().get("www-authenticate").is_none());
}

/// `invalid_client` after HTTP Basic is a 401 with a Basic challenge
/// (RFC 6749 §5.2); without Basic it stays a 400.
#[test]
fn test_invalid_client_after_basic_is_401() {
    let response = refusal(
        &refused("invalid_client"),
        true,
        r#"https://sid.example.com/i/"x""#,
    );
    assert_eq!(status_code(&response), "401");
    assert_eq!(
        response.metadata().get("www-authenticate").unwrap(),
        r#"Basic realm="https://sid.example.com/i/\"x\"""#
    );
    assert_eq!(json_body(&response)["error"], "invalid_client");

    let response = refusal(&refused("invalid_client"), false, "realm");
    assert_eq!(status_code(&response), "400");
}

/// A refusal without an OAuth code is a server-side condition: rate limit,
/// unavailability or an internal error, with Retry-After rounded up from
/// RetryInfo.
#[test]
fn test_refusal_without_a_code() {
    let limited: Status = ApiError::new(ErrorReason::RateLimitExceeded, "slow")
        .with_retry_after(std::time::Duration::from_millis(1500))
        .into();
    let response = refusal(&limited, false, "realm");
    assert_eq!(status_code(&response), "429");
    assert_eq!(json_body(&response)["error"], "temporarily_unavailable");
    assert_eq!(response.metadata().get("retry-after").unwrap(), "2");

    let response = refusal(&Status::unavailable("down"), false, "realm");
    assert_eq!(status_code(&response), "503");
    let response = refusal(&ApiError::internal().into(), false, "realm");
    assert_eq!(status_code(&response), "500");
    assert_eq!(json_body(&response)["error"], "server_error");
}

/// `slow_down` keeps its code and says when to poll again.
#[test]
fn test_slow_down_carries_retry_after() {
    let status: Status = ApiError::new(ErrorReason::RateLimitExceeded, "slow")
        .with_metadata("oauthError", "slow_down")
        .with_retry_after(std::time::Duration::from_secs(10))
        .into();
    let response = refusal(&status, false, "realm");
    assert_eq!(status_code(&response), "400");
    assert_eq!(json_body(&response)["error"], "slow_down");
    assert_eq!(response.metadata().get("retry-after").unwrap(), "10");
}

/// `error_description` keeps only the characters RFC 6749 §5.2 allows.
#[test]
fn test_error_description_characters() {
    assert_eq!(error_description("a \"b\" \\c é\n"), "a b c ");
    let response = invalid_request("bad \"thing\"");
    assert_eq!(json_body(&response)["error_description"], "bad thing");
    assert_eq!(
        json_body(&error_json(400, "invalid_request", "")),
        serde_json::json!({ "error": "invalid_request" })
    );
}

/// Only refusals the core gives after establishing the client and redirect
/// URI are redirected; a policy block is `access_denied`, a missing or too
/// weak sign-in sends the user to sign in (RFC 6749 §4.1.2.1).
#[test]
fn test_authorize_refusal_classification() {
    let unknown: Status = ApiError::new(ErrorReason::ApplicationNotFound, "unknown client")
        .with_metadata("field", "client_id")
        .into();
    assert_eq!(
        classify_authorize_refusal(&unknown),
        AuthorizeRefusal::Show(400, "invalid_client")
    );
    let unregistered: Status = ApiError::new(ErrorReason::InvalidFieldValue, "no")
        .with_metadata("field", "redirect_uri")
        .into();
    assert_eq!(
        classify_authorize_refusal(&unregistered),
        AuthorizeRefusal::Show(400, "invalid_request")
    );
    assert_eq!(
        classify_authorize_refusal(&refused("unsupported_response_type")),
        AuthorizeRefusal::Redirect("unsupported_response_type".into())
    );
    assert_eq!(
        classify_authorize_refusal(&Status::unauthenticated("sign in")),
        AuthorizeRefusal::SignIn
    );
    let step_up: Status = ApiError::new(ErrorReason::StepUpRequired, "stronger sign-in")
        .with_precondition("acr", "urn:sid:acr:standard", "authenticate at this level")
        .into();
    assert_eq!(
        classify_authorize_refusal(&step_up),
        AuthorizeRefusal::SignIn
    );
    assert_eq!(
        classify_authorize_refusal(&Status::permission_denied("blocked")),
        AuthorizeRefusal::Redirect("access_denied".into())
    );
    assert_eq!(
        classify_authorize_refusal(&Status::unavailable("maintenance")),
        AuthorizeRefusal::Show(503, "temporarily_unavailable")
    );
    assert_eq!(
        classify_authorize_refusal(&Status::internal("boom")),
        AuthorizeRefusal::Show(500, "server_error")
    );
}

fn location(response: &Response<HttpBody>) -> &str {
    response
        .metadata()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
}

/// The response keeps the client's own query, encodes what it adds, and
/// names the issuer (RFC 9207 §2); an empty state is left out.
#[test]
fn test_authorization_response() {
    let response = authorization_response(
        "https://app.example.com/cb?tenant=a",
        "https://sid.example.com/i/abc",
        &[("code", "x&y")],
        Some("s t"),
    );
    assert_eq!(status_code(&response), "303");
    assert_eq!(
        location(&response),
        "https://app.example.com/cb?tenant=a&code=x%26y&state=s+t&iss=https%3A%2F%2Fsid.example.com%2Fi%2Fabc"
    );
    assert_eq!(
        response.metadata().get("cache-control").unwrap(),
        "no-store"
    );

    let response = authorization_response("https://app.example.com/cb", "iss", &[], Some(""));
    assert_eq!(location(&response), "https://app.example.com/cb?iss=iss");

    let response = authorization_response("not a url", "iss", &[], None);
    assert_eq!(status_code(&response), "400");
    assert!(response.metadata().get("location").is_none());
}

/// The response URL alone, for a front end that sends the browser there
/// itself: the same query as the redirect, and no URL for a redirect URI
/// that is not one.
#[test]
fn test_authorization_response_url() {
    let url = authorization_response_url(
        "https://app.example.com/cb?tenant=a",
        "https://sid.example.com/i/abc",
        &[("error", "access_denied")],
        Some("s"),
    )
    .unwrap();
    assert_eq!(
        url.as_str(),
        "https://app.example.com/cb?tenant=a&error=access_denied&state=s&iss=https%3A%2F%2Fsid.example.com%2Fi%2Fabc"
    );
    assert!(authorization_response_url("not a url", "iss", &[], None).is_none());
}

/// A refused grant reaches the HTTP form as its RFC error: a missing
/// parameter `invalid_request`, a refusal its own code, a key mismatch
/// `invalid_dpop_proof`; a host's own refusal passes through unchanged.
#[test]
fn test_grant_refusal() {
    let error = |status: Status| json_body(&refusal(&status, false, "r"))["error"].clone();
    assert_eq!(
        error(grant_refusal(GrantFailure::MissingParameter("code"))),
        "invalid_request"
    );
    assert_eq!(
        error(grant_refusal(GrantFailure::Refused(
            TokenError::InvalidGrant,
            "used".into()
        ))),
        "invalid_grant"
    );
    assert_eq!(
        error(grant_refusal(GrantFailure::ProofMismatch)),
        "invalid_dpop_proof"
    );
    let host = grant_refusal(GrantFailure::Host(client_refused()));
    assert_eq!(error(host.clone()), "invalid_client");
    assert_eq!(
        status_code(&refusal(&host, true, "r")),
        "401",
        "a Basic client is challenged"
    );
    assert_eq!(
        status_code(&refusal(
            &grant_refusal(GrantFailure::Storage(sid_core::Error::Storage(
                "down".into()
            ))),
            false,
            "r"
        )),
        "500"
    );
}

/// A decided report answers success when recorded or unchanged, and the
/// contract's reasons otherwise: SESSION_NOT_FOUND for no session of the
/// client, INVALID_STATE for a sign-in under an ended one.
#[test]
fn test_report_outcome() {
    use sid_core::models::ReportOutcome;
    assert!(report_outcome(ReportOutcome::Recorded).is_ok());
    assert!(report_outcome(ReportOutcome::Unchanged).is_ok());
    let reason = |outcome| {
        let status = report_outcome(outcome).unwrap_err();
        (status.code(), extract_error_info(&status).unwrap().0)
    };
    assert_eq!(
        reason(ReportOutcome::NotFound),
        (Code::NotFound, "SESSION_NOT_FOUND".to_owned())
    );
    assert_eq!(
        reason(ReportOutcome::SessionEnded),
        (Code::FailedPrecondition, "INVALID_STATE".to_owned())
    );
}

/// An undecided report names its malformed field as `invalid_request`, and
/// a store failure is a server error, not the site's fault.
#[test]
fn test_report_refusal() {
    use sid_authn::grant::report::ReportFailure;
    let missing = report_refusal(ReportFailure::Missing("observed_at"));
    assert_eq!(
        json_body(&refusal(&missing, false, "r"))["error"],
        "invalid_request"
    );
    assert!(missing.message().contains("observed_at"));
    let down = report_refusal(ReportFailure::Storage(sid_core::Error::Storage(
        "down".into(),
    )));
    assert_eq!(status_code(&refusal(&down, false, "r")), "500");
}

/// The sign-in redirect keeps the page's own query and carries the request
/// to return to.
#[test]
fn test_sign_in_redirect() {
    let login = url::Url::parse("https://login.sid.example.com/in?tenant=a").unwrap();
    let back = url::Url::parse("https://sid.example.com/i/h/oauth2/authorize?client_id=c").unwrap();
    let response = sign_in(&login, &back);
    assert_eq!(status_code(&response), "303");
    assert_eq!(
        location(&response),
        "https://login.sid.example.com/in?tenant=a&rd=https%3A%2F%2Fsid.example.com%2Fi%2Fh%2Foauth2%2Fauthorize%3Fclient_id%3Dc"
    );
}

/// The bug: the consent page was the sign-in page's sibling without the
/// sign-in page's query, so a root-addressed issuer's route hint was lost
/// and the page called its ceremonies on another issuer's surface. The
/// consent page keeps that query; the redirect adds the operation and `rd`.
#[test]
fn test_consent_page_keeps_the_sign_in_hints() {
    let login = url::Url::parse("https://sid.example.com/account/login?route=%2Fi%2Fh&federated=1")
        .unwrap();
    let page = consent_page(&login).unwrap();
    assert_eq!(
        page.as_str(),
        "https://sid.example.com/account/consent?route=%2Fi%2Fh&federated=1"
    );
    let back = url::Url::parse("https://sid.example.com/oauth2/authorize?operation=o").unwrap();
    let response = consent(&page, "o", &back);
    assert_eq!(
        location(&response),
        "https://sid.example.com/account/consent?route=%2Fi%2Fh&federated=1&operation=o&rd=https%3A%2F%2Fsid.example.com%2Foauth2%2Fauthorize%3Foperation%3Do"
    );
    // A sign-in page without hints gives a consent page without a query.
    let plain = url::Url::parse("https://sid.example.com/account/login").unwrap();
    assert_eq!(
        consent_page(&plain).unwrap().as_str(),
        "https://sid.example.com/account/consent"
    );
}

/// A page is plain text with its status.
#[test]
fn test_page() {
    let response = page(404, "Unknown issuer");
    assert_eq!(status_code(&response), "404");
    assert_eq!(response.get_ref().content_type, "text/plain; charset=utf-8");
    assert_eq!(response.get_ref().data, b"Unknown issuer");
}

/// A link page carries its text and one escaped link, may not be framed and
/// loads nothing; a quote in the target cannot leave its attribute.
#[test]
fn test_link_page() {
    let response = link_page(
        403,
        "You did not sign in.",
        "Sign in again",
        "/a?b=1&c=\"x\"",
    );
    assert_eq!(status_code(&response), "403");
    assert_eq!(response.get_ref().content_type, "text/html; charset=utf-8");
    let html = String::from_utf8(response.get_ref().data.clone()).unwrap();
    assert!(html.contains("<p>You did not sign in.</p>"), "{html}");
    assert!(
        html.contains("<a href=\"/a?b=1&amp;c=&quot;x&quot;\">Sign in again</a>"),
        "{html}"
    );
    let header = |name| response.metadata().get(name).unwrap().to_str().unwrap();
    assert_eq!(header("cache-control"), "no-store");
    assert_eq!(header("x-frame-options"), "DENY");
    assert_eq!(
        header("content-security-policy"),
        "default-src 'none'; frame-ancestors 'none'"
    );
}

/// A raw answer with no content keeps an empty content type.
#[test]
fn test_raw_answer() {
    let response = raw(200, "", Vec::new());
    assert_eq!(status_code(&response), "200");
    assert!(response.get_ref().data.is_empty());
    assert!(response.get_ref().content_type.is_empty());
    assert_eq!(quoted("a\"b\\c\u{7f}"), "a\\\"b\\\\c");
}

/// A `DPoP` header the transcoder refuses is answered as an invalid proof at
/// every issuer's token endpoint (RFC 9449 §5, RFC 6749 §5.2) and nowhere
/// else: another route, method or header keeps the transcoder's own answer.
#[test]
fn test_token_proof_refusal() {
    use structured_proxy::hooks::{ForwardedHeaderRefusal, RequestParts};

    let headers = http::HeaderMap::new();
    let client = structured_proxy::ClientAddress::from_peer(None);
    let answer = |method: http::Method, path: &str, header: &'static str| {
        TokenProofRefusal.respond(
            &RequestParts::new(&method, path, None, &headers, &client),
            &http::HeaderName::from_static(header),
        )
    };

    for path in ["/oauth2/token", "/i/abc/oauth2/token"] {
        let response = answer(http::Method::POST, path, "dpop").expect(path);
        assert_eq!(response.status, http::StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            response.headers[http::header::CONTENT_TYPE],
            "application/json"
        );
        assert_eq!(response.headers[http::header::CACHE_CONTROL], "no-store");
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["error"], "invalid_dpop_proof", "{path}");
        assert!(body["error_description"].is_string(), "{path}");
    }
    assert!(answer(http::Method::POST, "/oauth2/revoke", "dpop").is_none());
    assert!(answer(http::Method::GET, "/oauth2/token", "dpop").is_none());
    assert!(answer(http::Method::POST, "/oauth2/token", "authorization").is_none());
}
