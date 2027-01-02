// SPDX-License-Identifier: AGPL-3.0-only
//! The HTTP form of an issuer's OAuth endpoints: a form-encoded request body
//! in (RFC 6749 §3.2), the RFC's JSON, status and headers out. The body
//! travels as `google.api.HttpBody`, the status as `x-http-code` response
//! metadata and the headers as response metadata, which the transcoder turns
//! into the HTTP answer. The token endpoint's refusals are typed statuses
//! whose ErrorInfo names the RFC error code [`refusal`] answers with.

pub mod client_metadata;

use std::borrow::Cow;
use std::collections::HashMap;

use crate::grpc_error::refuse::{internal, storage_failure};
use crate::grpc_error::{ApiError, ErrorReason, extract_error_info, extract_retry_delay};
use sid_proto::google::api::HttpBody;
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::{Code, Response, Status};

use sid_authn::client_auth::{ClientAuthentication, ClientRefusal};
use sid_authn::grant::GrantFailure;
use sid_authn::oauth2::TokenError;

/// Parameters a request may repeat: `resource` (RFC 8707 §2, RFC 8693
/// §2.1) and the token exchange `audience` (RFC 8693 §2.1).
const REPEATABLE: &[&str] = &["resource", "audience"];

/// The parameters of a form request.
pub struct Form {
    single: HashMap<String, String>,
    repeated: HashMap<String, Vec<String>>,
}

impl Form {
    /// Read `body` as an `application/x-www-form-urlencoded` form, the only
    /// request format of the endpoints (RFC 6749 §3.2). A parameter given
    /// twice is refused (RFC 6749 §3.2: "MUST NOT be included more than
    /// once"), except those RFC 8707 §2 and RFC 8693 §2.1 let repeat. The error is the
    /// `invalid_request` description.
    pub fn parse(body: Option<&HttpBody>) -> Result<Self, &'static str> {
        let body = body.ok_or("the request has no body")?;
        let media_type = body.content_type.split(';').next().unwrap_or("").trim();
        if !media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            return Err("the request body must be application/x-www-form-urlencoded");
        }
        let mut single = HashMap::new();
        let mut repeated: HashMap<String, Vec<String>> = HashMap::new();
        for (name, value) in url::form_urlencoded::parse(&body.data) {
            if REPEATABLE.contains(&name.as_ref()) {
                repeated
                    .entry(name.into_owned())
                    .or_default()
                    .push(value.into_owned());
            } else if single
                .insert(name.into_owned(), value.into_owned())
                .is_some()
            {
                return Err("a parameter is repeated");
            }
        }
        Ok(Self { single, repeated })
    }

    /// The value of `name`; a parameter sent without a value counts as
    /// omitted (RFC 6749 §3.2).
    pub fn take(&mut self, name: &str) -> Option<String> {
        self.single.remove(name).filter(|value| !value.is_empty())
    }

    /// Every value of the repeatable parameter `name`, in request order,
    /// empty values omitted.
    pub fn take_all(&mut self, name: &str) -> Vec<String> {
        let mut values = self.repeated.remove(name).unwrap_or_default();
        values.retain(|value| !value.is_empty());
        values
    }
}

/// A `max_age` that is not a non-negative number of seconds (OIDC Core 1.0
/// §3.1.2.1): nothing about the request's client is established yet, so it
/// is shown, not redirected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedMaxAge;

/// The authorization request a POST form carries (OIDC Core 1.0 §3.1.2.1):
/// the same request, parameter for parameter, as the GET form of the same
/// endpoint carries in its query, for the issuer `issuer_handle` names. A
/// `sign_in` value this issuer does not know states no choice. Which of
/// these the serving issuer admits stays its own decision.
pub fn authorize_request(
    form: &mut Form,
    issuer_handle: String,
) -> Result<sid_proto::sid::v1::OAuth2AuthorizeRequest, MalformedMaxAge> {
    let max_age = form
        .take("max_age")
        .map(|value| value.parse::<u32>())
        .transpose()
        .map_err(|_| MalformedMaxAge)?;
    Ok(sid_proto::sid::v1::OAuth2AuthorizeRequest {
        client_id: form.take("client_id").unwrap_or_default(),
        redirect_uri: form.take("redirect_uri").unwrap_or_default(),
        response_type: form.take("response_type").unwrap_or_default(),
        scope: form.take("scope"),
        state: form.take("state"),
        code_challenge: form.take("code_challenge"),
        code_challenge_method: form.take("code_challenge_method"),
        nonce: form.take("nonce"),
        acr_values: form.take("acr_values"),
        issuer_handle,
        resource: form.take_all("resource"),
        prompt: form.take("prompt"),
        max_age,
        request_uri: form.take("request_uri"),
        sign_in: form
            .take("sign_in")
            .and_then(|value| sid_proto::sid::v1::SignInEntry::from_str_name(&value))
            .map(|entry| entry as i32),
        claims: form.take("claims"),
        invite: form.take("invite"),
        invitation: form.take("invitation"),
    })
}

/// An answer with `status`, a JSON `body`, and the `cache-control: no-store`
/// every OAuth answer carrying or refusing a credential needs (RFC 6749 §5.1,
/// §5.2).
pub fn json(status: u16, body: &serde_json::Value) -> Response<HttpBody> {
    let mut response = raw(status, "application/json", body.to_string().into_bytes());
    let metadata = response.metadata_mut();
    metadata.insert("cache-control", MetadataValue::from_static("no-store"));
    metadata.insert("pragma", MetadataValue::from_static("no-cache"));
    response
}

/// An answer with `status` and a body of `content_type` (empty for none).
pub fn raw(status: u16, content_type: &str, data: Vec<u8>) -> Response<HttpBody> {
    let mut response = Response::new(HttpBody {
        content_type: content_type.to_string(),
        data,
        extensions: Vec::new(),
    });
    response.metadata_mut().insert(
        "x-http-code",
        status
            .to_string()
            .parse()
            .expect("a status code is a header value"),
    );
    response
}

/// An `invalid_request` answer with `description` (RFC 6749 §5.2).
pub fn invalid_request(description: &str) -> Response<HttpBody> {
    error_json(400, "invalid_request", description)
}

/// Whether the request authenticates its client with HTTP Basic (RFC 7617),
/// whatever its credentials: such a client is challenged when refused
/// (RFC 6749 §5.2). An endpoint answers a form missing a required parameter
/// `invalid_request` before it authenticates the client, so one request
/// gets one answer at every issuer.
pub fn uses_basic(metadata: &tonic::metadata::MetadataMap) -> bool {
    metadata
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
}

/// The RFC answer to a refusal of the typed endpoint. Its `error` is the
/// code in ErrorInfo `oauthError` (RFC 6749 §5.2, RFC 8628 §3.5), status
/// 400, except `invalid_client` for a client that used HTTP Basic: 401 with
/// a Basic challenge for `realm` (RFC 6749 §5.2). A refusal without a code is
/// a server-side condition: 429, 503 or 500 with the RFC 6749 §4.1.2.1 code
/// that names it, and `Retry-After` when the refusal says when to retry
/// (RFC 9110 §10.2.3).
pub fn refusal(status: &Status, basic_used: bool, realm: &str) -> Response<HttpBody> {
    let description = status.message();
    let Some(error) =
        extract_error_info(status).and_then(|(_, _, mut metadata)| metadata.remove("oauthError"))
    else {
        let (code, error) = match status.code() {
            Code::ResourceExhausted => (429, "temporarily_unavailable"),
            Code::Unavailable => (503, "temporarily_unavailable"),
            _ => (500, "server_error"),
        };
        let mut response = error_json(code, error, description);
        copy_retry_after(status, response.metadata_mut());
        return response;
    };
    if error == "invalid_client" && basic_used {
        let mut response = error_json(401, &error, description);
        let challenge = format!(r#"Basic realm="{}""#, quoted(realm));
        match challenge.parse() {
            Ok(value) => {
                response.metadata_mut().insert("www-authenticate", value);
            }
            Err(e) => tracing::error!(error = %e, "Basic challenge is not a header value"),
        }
        return response;
    }
    let mut response = error_json(400, &error, description);
    copy_retry_after(status, response.metadata_mut());
    response
}

/// The RFC answer to a refusal of dynamic registration or client management.
/// Metadata refused under an ErrorInfo `oauthError` is 400 with that code
/// (RFC 7591 §3.2.2), other refused metadata 400 `invalid_client_metadata`.
/// A missing, invalid or used-up initial or registration access token is
/// 401 with a `Bearer` challenge (RFC 6750 §3), naming `invalid_token` when a
/// token was presented (RFC 6750 §3.1) and nothing when none was. An
/// unknown issuer is 404; a server-side failure 503 or 500.
pub fn registration_refusal(status: &Status, token_presented: bool) -> Response<HttpBody> {
    let description = status.message();
    if let Some(error) =
        extract_error_info(status).and_then(|(_, _, mut metadata)| metadata.remove("oauthError"))
    {
        return error_json(400, &error, description);
    }
    match status.code() {
        Code::Unauthenticated | Code::ResourceExhausted => {
            let (mut response, challenge) = if token_presented {
                (
                    error_json(401, "invalid_token", description),
                    r#"Bearer error="invalid_token""#,
                )
            } else {
                (raw(401, "", Vec::new()), "Bearer")
            };
            response
                .metadata_mut()
                .insert("www-authenticate", MetadataValue::from_static(challenge));
            response
        }
        Code::NotFound => raw(404, "", Vec::new()),
        Code::InvalidArgument | Code::FailedPrecondition | Code::PermissionDenied => {
            error_json(400, "invalid_client_metadata", description)
        }
        Code::Unavailable => error_json(503, "temporarily_unavailable", description),
        _ => error_json(500, "server_error", description),
    }
}

/// `{error, error_description}` with `status` (RFC 6749 §5.2).
pub fn error_json(status: u16, error: &str, description: &str) -> Response<HttpBody> {
    json(status, &error_body(error, description))
}

/// The RFC 6749 §5.2 error object: `error`, and `error_description` when
/// `description` has any character the RFC allows there.
fn error_body(error: &str, description: &str) -> serde_json::Value {
    let mut body = serde_json::json!({ "error": error });
    let description = error_description(description);
    if !description.is_empty() {
        body["error_description"] = serde_json::Value::String(description);
    }
    body
}

/// The token endpoint's answer to a `DPoP` header the transcoder refuses
/// before the endpoint is called (empty, or not visible ASCII): the answer
/// the endpoint gives the same value arriving as gRPC metadata. RFC 9449 §5
/// with RFC 6749 §5.2: an invalid proof is 400 `invalid_dpop_proof`, and a
/// header that is present is a proof, however malformed. Any other route or
/// header keeps the transcoder's own answer.
#[cfg(feature = "http")]
#[derive(Debug, Clone, Copy)]
pub struct TokenProofRefusal;

#[cfg(feature = "http")]
impl structured_proxy::hooks::ForwardedHeaderRefusal for TokenProofRefusal {
    fn respond(
        &self,
        request: &structured_proxy::hooks::RequestParts<'_>,
        header: &http::HeaderName,
    ) -> Option<structured_proxy::hooks::RouteResponse> {
        // The token endpoint of every issuer: `/oauth2/token` at the root and
        // under `/i/{issuer_handle}` (issuer.proto).
        if header != "dpop"
            || request.method != http::Method::POST
            || !request.path.ends_with("/oauth2/token")
        {
            return None;
        }
        let body = error_body(
            TokenError::InvalidDpopProof.code(),
            "invalid DPoP proof: header is empty or not ASCII",
        );
        let mut response = structured_proxy::hooks::RouteResponse::new(
            http::StatusCode::BAD_REQUEST,
            body.to_string(),
        );
        // What every token endpoint answer carries (RFC 6749 §5.1, §5.2).
        for (name, value) in [
            (http::header::CONTENT_TYPE, "application/json"),
            (http::header::CACHE_CONTROL, "no-store"),
            (http::header::PRAGMA, "no-cache"),
        ] {
            response
                .headers
                .insert(name, http::HeaderValue::from_static(value));
        }
        Some(response)
    }
}

/// `description` restricted to the characters RFC 6749 §5.2 allows in
/// `error_description` (%x20-21 / %x23-5B / %x5D-7E: printable ASCII without
/// `"` and `\`).
fn error_description(description: &str) -> String {
    description
        .chars()
        .filter(|c| matches!(c, ' '..='~') && *c != '"' && *c != '\\')
        .collect()
}

/// `value` as the content of an RFC 9110 §5.6.4 quoted-string.
fn quoted(value: &str) -> String {
    value
        .chars()
        .filter(|c| matches!(c, ' '..='~'))
        .flat_map(|c| match c {
            '"' | '\\' => vec!['\\', c],
            c => vec![c],
        })
        .collect()
}

/// A redirect of the browser to `location`: 303, so a POSTed form is not sent
/// on (RFC 9700 §4.11), and not stored by caches, since it may carry a code.
pub fn redirect(location: &url::Url) -> Response<HttpBody> {
    let mut response = raw(303, "", Vec::new());
    let metadata = response.metadata_mut();
    metadata.insert(
        "location",
        location
            .as_str()
            .parse()
            .expect("a serialized URL is a header value"),
    );
    metadata.insert("cache-control", MetadataValue::from_static("no-store"));
    response
}

/// A page with `status` and plain `text`, shown instead of a redirect.
pub fn page(status: u16, text: &str) -> Response<HttpBody> {
    let mut response = raw(
        status,
        "text/plain; charset=utf-8",
        text.as_bytes().to_vec(),
    );
    response
        .metadata_mut()
        .insert("cache-control", MetadataValue::from_static("no-store"));
    response
}

/// A page asking `question`, with a form that POSTs `confirmation` back to
/// the URL it was served at, and a link back to `return_to` for declining.
/// It may not be framed (CSP `frame-ancestors`, `X-Frame-Options`), so
/// another site cannot overlay it to trick a click, and its form may post
/// only to this origin.
pub fn confirmation_page(
    question: &str,
    confirmation: &str,
    return_to: Option<&url::Url>,
) -> Response<HttpBody> {
    // `confirmation` is base64url, `question` a fixed text: neither needs
    // escaping, and the form's action is the page itself. The return link is
    // a client's registered URI with the relying party's `state`, escaped.
    let back = return_to
        .map(|target| {
            format!(
                "<p><a href=\"{}\">Return to the application</a></p>",
                html_attribute(target.as_str())
            )
        })
        .unwrap_or_default();
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Sign out</title></head>\
         <body><p>{question}</p><form method=\"post\">\
         <input type=\"hidden\" name=\"confirmation\" value=\"{confirmation}\">\
         <button type=\"submit\">Sign out</button></form>{back}</body></html>"
    );
    let mut response = raw(200, "text/html; charset=utf-8", html.into_bytes());
    let metadata = response.metadata_mut();
    metadata.insert("cache-control", MetadataValue::from_static("no-store"));
    metadata.insert(
        "content-security-policy",
        MetadataValue::from_static(
            "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    metadata.insert("x-frame-options", MetadataValue::from_static("DENY"));
    response
}

/// A page saying `text` with one link, `label`, to `href`, a target the
/// caller established (a path of its own origin). It may not be framed and
/// loads nothing.
pub fn link_page(status: u16, text: &str, label: &str, href: &str) -> Response<HttpBody> {
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title></head>\
         <body><p>{}</p><p><a href=\"{}\">{}</a></p></body></html>",
        html_attribute(text),
        html_attribute(text),
        html_attribute(href),
        html_attribute(label),
    );
    let mut response = raw(status, "text/html; charset=utf-8", html.into_bytes());
    let metadata = response.metadata_mut();
    metadata.insert("cache-control", MetadataValue::from_static("no-store"));
    metadata.insert(
        "content-security-policy",
        MetadataValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    metadata.insert("x-frame-options", MetadataValue::from_static("DENY"));
    response
}

/// `value` escaped for a double-quoted HTML attribute (HTML Living Standard
/// §13.1.2.3: `"` ends it, `&` starts a character reference).
fn html_attribute(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '"' => escaped.push_str("&quot;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// How the authorization endpoint answers a refusal of the typed request.
#[derive(Debug, PartialEq, Eq)]
pub enum AuthorizeRefusal {
    /// Shown, never redirected: the client or its exact redirect URI is not
    /// established (RFC 6749 §4.1.2.1), or the refusal is not one the core
    /// gives only after establishing them.
    Show(u16, &'static str),
    /// The user must sign in, or sign in again at a higher level.
    SignIn,
    /// Sent to the established redirect URI as this `error` code.
    Redirect(String),
}

/// Classify a refusal of `OAuth2Authorize`. The core establishes the client
/// and its exact redirect URI before anything else and marks those two
/// refusals (`ApplicationNotFound`, and `field = redirect_uri` without an
/// OAuth code), so only what it refuses after that point is redirected.
pub fn classify_authorize_refusal(status: &Status) -> AuthorizeRefusal {
    let oauth_error =
        extract_error_info(status).and_then(|(_, _, mut metadata)| metadata.remove("oauthError"));
    match status.code() {
        Code::Unauthenticated => AuthorizeRefusal::SignIn,
        // The session is below the level or methods the client requires: the
        // user signs in again (OIDC Core 1.0 §3.1.2.3).
        Code::FailedPrecondition => AuthorizeRefusal::SignIn,
        // A policy block, given only once the client is established
        // (RFC 6749 §4.1.2.1 `access_denied`).
        Code::PermissionDenied => AuthorizeRefusal::Redirect("access_denied".into()),
        Code::InvalidArgument => match oauth_error {
            Some(error) => AuthorizeRefusal::Redirect(error),
            None => AuthorizeRefusal::Show(400, "invalid_request"),
        },
        Code::NotFound => AuthorizeRefusal::Show(400, "invalid_client"),
        Code::Unavailable => AuthorizeRefusal::Show(503, "temporarily_unavailable"),
        _ => AuthorizeRefusal::Show(500, "server_error"),
    }
}

/// The authorization response (RFC 6749 §4.1.2, §4.1.2.1): `redirect_uri`
/// with `params`, `state` and the issuer as `iss` (RFC 9207 §2) added to its
/// query, keeping the query it already has.
pub fn authorization_response(
    redirect_uri: &str,
    issuer: &str,
    params: &[(&str, &str)],
    state: Option<&str>,
) -> Response<HttpBody> {
    match authorization_response_url(redirect_uri, issuer, params, state) {
        Some(url) => redirect(&url),
        None => page(400, "Authorization request refused: invalid_request"),
    }
}

/// The URL [`authorization_response`] redirects to, for a front end that
/// sends the browser there itself; `None` when `redirect_uri` is not a URL.
pub fn authorization_response_url(
    redirect_uri: &str,
    issuer: &str,
    params: &[(&str, &str)],
    state: Option<&str>,
) -> Option<url::Url> {
    let mut url = url::Url::parse(redirect_uri).ok()?;
    {
        let mut query = url.query_pairs_mut();
        for (key, value) in params {
            query.append_pair(key, value);
        }
        if let Some(state) = state.filter(|s| !s.is_empty()) {
            query.append_pair("state", state);
        }
        query.append_pair("iss", issuer);
    }
    Some(url)
}

/// The sign-in page `login`, told to return to `authorize_url` (`rd`).
pub fn sign_in(login: &url::Url, authorize_url: &url::Url) -> Response<HttpBody> {
    let mut url = login.clone();
    url.query_pairs_mut()
        .append_pair("rd", authorize_url.as_str());
    redirect(&url)
}

/// The consent page beside the sign-in page `login`, with the hints the
/// sign-in page's query carries (the issuer's route on a shared host): the
/// consent page runs its calls on the same issuer surface as the sign-in.
pub fn consent_page(login: &url::Url) -> Option<url::Url> {
    let mut page = login.join("consent").ok()?;
    page.set_query(login.query());
    Some(page)
}

/// The consent page `page`, told the operation it reviews and the issuer's
/// continuation it returns to after the decision (`rd`), which carries no
/// code or destination of its own.
pub fn consent(
    page: &url::Url,
    operation: impl std::fmt::Display,
    continuation: &url::Url,
) -> Response<HttpBody> {
    let mut url = page.clone();
    url.query_pairs_mut()
        .append_pair("operation", &operation.to_string())
        .append_pair("rd", continuation.as_str());
    redirect(&url)
}

/// A token endpoint refusal as an [`ApiError`]: `ErrorInfo.metadata["oauthError"]`
/// carries the RFC 6749 §5.2 `error` code [`refusal`] answers with.
pub fn token_error(error: TokenError, message: impl Into<Cow<'static, str>>) -> ApiError {
    let reason = match error {
        TokenError::InvalidClient => ErrorReason::AuthenticationFailed,
        TokenError::UnauthorizedClient | TokenError::AccessDenied => {
            ErrorReason::InsufficientPermissions
        }
        TokenError::InvalidScope => ErrorReason::ScopeNotGranted,
        // The user has not yet consented to the device request.
        TokenError::AuthorizationPending => ErrorReason::ConsentRequired,
        TokenError::SlowDown => ErrorReason::RateLimitExceeded,
        TokenError::ExpiredToken => ErrorReason::OperationExpired,
        TokenError::InvalidRequest
        | TokenError::InvalidGrant
        | TokenError::UnsupportedGrantType
        | TokenError::UnsupportedTokenType
        | TokenError::InvalidDpopProof
        | TokenError::InvalidTarget => ErrorReason::InvalidFieldValue,
    };
    ApiError::new(reason, message).with_metadata("oauthError", error.code())
}

/// A token endpoint refusal with `error` (RFC 6749 §5.2).
pub fn token_refusal(error: TokenError, message: impl Into<Cow<'static, str>>) -> Status {
    token_error(error, message).into()
}

/// The client failed to authenticate (RFC 6749 §5.2 `invalid_client`); what
/// failed goes to the log, never to the client.
pub fn client_refused() -> Status {
    token_refusal(TokenError::InvalidClient, "client authentication failed")
}

/// A request whose target resource is refused (RFC 8707 §2
/// `invalid_target`), naming the `resource` parameter.
pub fn target_refused(refusal: sid_authn::target::TargetRefusal) -> Status {
    token_error(TokenError::InvalidTarget, refusal.to_string())
        .with_field_violation("resource", refusal.to_string())
        .with_metadata("field", "resource")
        .into()
}

/// A required token request parameter is missing (RFC 6749 §5.2
/// `invalid_request`).
pub fn missing_parameter(field: &'static str) -> Status {
    ApiError::new(
        ErrorReason::RequiredFieldMissing,
        format!("{field} is required"),
    )
    .with_field_violation(field, "required")
    .with_metadata("field", field)
    .with_metadata("oauthError", TokenError::InvalidRequest.code())
    .into()
}

/// A DPoP proof that is not valid for the request (RFC 9449 §7.1
/// `invalid_dpop_proof`).
pub fn dpop_refusal(detail: impl std::fmt::Display) -> Status {
    ApiError::new(
        ErrorReason::InvalidFieldValue,
        format!("invalid DPoP proof: {detail}"),
    )
    .with_metadata("field", "DPoP")
    .with_metadata("oauthError", TokenError::InvalidDpopProof.code())
    .into()
}

/// The form of a request to an issuer's token, revocation or introspection
/// endpoint, decoded as every issuer decodes it: the body is the form, its
/// one required parameter (`grant_type`, `token`) is present and not empty,
/// and whether the client used HTTP Basic is known for the challenge. The
/// client's credentials stay in the form until [`Self::credentials`] takes
/// them, after the operation decided it serves the request.
pub struct EndpointForm {
    pub form: Form,
    /// The value of the endpoint's required parameter.
    pub required: String,
    /// Whether the client used HTTP Basic (RFC 6749 §5.2 challenge).
    pub basic: bool,
}

/// Why a body is no endpoint form; [`Self::answer`] is the RFC 6749 §5.2
/// `invalid_request` answer every issuer gives it.
#[derive(Debug)]
pub struct MalformedForm(std::borrow::Cow<'static, str>);

impl MalformedForm {
    pub fn answer(&self) -> Response<HttpBody> {
        invalid_request(&self.0)
    }
}

/// [`EndpointForm`] of `body`, or why it is a body that is not the form or
/// lacks `required`: a missing parameter is answered before the client is
/// authenticated, whatever its credentials.
pub fn endpoint_form(
    metadata: &MetadataMap,
    body: Option<&HttpBody>,
    required: &'static str,
) -> Result<EndpointForm, MalformedForm> {
    let mut form = Form::parse(body).map_err(|why| MalformedForm(why.into()))?;
    let Some(value) = form.take(required).filter(|value| !value.is_empty()) else {
        return Err(MalformedForm(format!("{required} is required").into()));
    };
    Ok(EndpointForm {
        form,
        required: value,
        basic: uses_basic(metadata),
    })
}

impl EndpointForm {
    /// The client authentication the request presents: HTTP Basic in
    /// `metadata` or the body credentials, taken from the form.
    pub fn credentials(&mut self, metadata: &MetadataMap) -> Result<ClientAuthentication, Status> {
        client_authentication(
            metadata,
            self.form.take("client_id").as_deref(),
            self.form.take("client_secret").as_deref(),
            self.form.take("client_assertion").as_deref(),
            self.form.take("client_assertion_type").as_deref(),
        )
    }
}

/// The request's `authorization` value; one that is not ASCII is none.
pub fn authorization(metadata: &MetadataMap) -> Option<&str> {
    metadata
        .get("authorization")
        .and_then(|value| value.to_str().ok())
}

/// A token request (RFC 6749 §3.2) as every issuer reads its form: the
/// required `grant_type` checked before anything else, then the parameters
/// of every grant the operation may select, and whether the client used
/// HTTP Basic for the challenge.
pub fn token_request(
    metadata: &MetadataMap,
    body: Option<&HttpBody>,
    issuer_handle: String,
) -> Result<(sid_proto::sid::v1::OAuth2TokenRequest, bool), MalformedForm> {
    let EndpointForm {
        mut form,
        required: grant_type,
        basic,
    } = endpoint_form(metadata, body, "grant_type")?;
    let request = sid_proto::sid::v1::OAuth2TokenRequest {
        grant_type,
        code: form.take("code"),
        redirect_uri: form.take("redirect_uri"),
        client_id: form.take("client_id"),
        client_secret: form.take("client_secret"),
        refresh_token: form.take("refresh_token"),
        code_verifier: form.take("code_verifier"),
        scope: form.take("scope"),
        client_assertion: form.take("client_assertion"),
        client_assertion_type: form.take("client_assertion_type"),
        subject_token: form.take("subject_token"),
        subject_token_type: form.take("subject_token_type"),
        issuer_handle,
        device_code: form.take("device_code"),
        resource: form.take_all("resource"),
        audience: form.take_all("audience"),
        requested_token_type: form.take("requested_token_type"),
    };
    Ok((request, basic))
}

/// The token endpoint's answer to `issued`, the same at every issuer.
pub fn token_answer(
    issued: Result<sid_proto::sid::v1::OAuth2TokenResponse, Status>,
    basic: bool,
    realm: &str,
) -> Response<HttpBody> {
    match issued {
        Ok(response) => issued_tokens(response),
        Err(status) => refusal(&status, basic, realm),
    }
}

/// A revocation request (RFC 7009 §2.1) as every issuer reads its form: the
/// required `token` checked before anything else (the hint only speeds
/// lookup), and whether the client used HTTP Basic for the challenge.
pub fn revoke_request(
    metadata: &MetadataMap,
    body: Option<&HttpBody>,
    issuer_handle: String,
) -> Result<(sid_proto::sid::v1::OAuth2RevokeRequest, bool), MalformedForm> {
    let EndpointForm {
        mut form,
        required: token,
        basic,
    } = endpoint_form(metadata, body, "token")?;
    let request = sid_proto::sid::v1::OAuth2RevokeRequest {
        token,
        token_type_hint: form.take("token_type_hint"),
        issuer_handle,
        client_id: form.take("client_id"),
        client_secret: form.take("client_secret"),
        client_assertion: form.take("client_assertion"),
        client_assertion_type: form.take("client_assertion_type"),
    };
    Ok((request, basic))
}

/// The revocation endpoint's answer to `revoked`, the same at every issuer:
/// 200 with no content, also for a token that is unknown or already revoked
/// (RFC 7009 §2.2).
pub fn revoke_answer(revoked: Result<(), Status>, basic: bool, realm: &str) -> Response<HttpBody> {
    match revoked {
        Ok(()) => raw(200, "", Vec::new()),
        Err(status) => refusal(&status, basic, realm),
    }
}

/// The client authentication a request presents: HTTP Basic in its
/// `authorization` metadata, or the given body parameters (RFC 6749 §2.3).
/// An `authorization` value that is not ASCII is no credential.
pub fn client_authentication(
    metadata: &MetadataMap,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    client_assertion: Option<&str>,
    client_assertion_type: Option<&str>,
) -> Result<ClientAuthentication, Status> {
    ClientAuthentication::from_request(
        authorization(metadata),
        client_id,
        client_secret,
        client_assertion,
        client_assertion_type,
    )
    .map_err(client_refusal)
}

/// The answer to a client the request does not authenticate, as every
/// issuer answers it: a malformed request `invalid_request`, a credential
/// that authenticates nobody `invalid_client` (RFC 6749 §5.2), an
/// unreachable replay record unavailable rather than success.
pub fn client_refusal(refusal: ClientRefusal) -> Status {
    match refusal {
        ClientRefusal::Malformed => {
            token_refusal(TokenError::InvalidRequest, ClientRefusal::MALFORMED)
        }
        ClientRefusal::Refused => client_refused(),
        ClientRefusal::ReplayRecordUnavailable(e) => {
            crate::grpc_error::refuse::dependency_unavailable("client assertion replay record", e)
        }
    }
}

/// The token endpoint's answer to an issued grant (RFC 6749 §5.1; RFC 8693
/// §2.2.1 for `issued_token_type`), the same at every issuer: the members
/// the response carries, `expires_in` a JSON number, absent ones omitted.
pub fn issued_tokens(issued: sid_proto::sid::v1::OAuth2TokenResponse) -> Response<HttpBody> {
    let mut body = serde_json::Map::new();
    body.insert("access_token".into(), issued.access_token.into());
    body.insert("token_type".into(), issued.token_type.into());
    body.insert("expires_in".into(), issued.expires_in.into());
    for (name, value) in [
        ("refresh_token", issued.refresh_token),
        ("id_token", issued.id_token),
        ("scope", issued.scope),
        ("issued_token_type", issued.issued_token_type),
    ] {
        if let Some(value) = value {
            body.insert(name.into(), value.into());
        }
    }
    json(200, &serde_json::Value::Object(body))
}

/// The token endpoint's answer to a refused or failed grant.
pub fn grant_refusal(failure: GrantFailure<Status>) -> Status {
    match failure {
        GrantFailure::MissingParameter(field) => missing_parameter(field),
        GrantFailure::Client(refusal) => client_refusal(refusal),
        GrantFailure::Refused(error, description) => token_refusal(error, description),
        GrantFailure::ProofMismatch => dpop_refusal("refresh token is bound to another key"),
        GrantFailure::Storage(e) => storage_failure(e),
        GrantFailure::Issuance(e) => internal("issue tokens", e),
        GrantFailure::Host(status) => status,
    }
}

/// The answer to a site's decided report of a local application session:
/// success when the issuer recorded it or it changed nothing,
/// SESSION_NOT_FOUND for no such session of the client, INVALID_STATE for a
/// sign-in under an ended one.
pub fn report_outcome(outcome: sid_core::models::ReportOutcome) -> Result<(), Status> {
    use sid_core::models::ReportOutcome;
    match outcome {
        ReportOutcome::Recorded | ReportOutcome::Unchanged => Ok(()),
        ReportOutcome::NotFound => Err(ApiError::new(
            ErrorReason::SessionNotFound,
            "no such session of this client",
        )
        .into()),
        ReportOutcome::SessionEnded => {
            Err(ApiError::new(ErrorReason::InvalidState, "the session has ended").into())
        }
    }
}

/// The answer to a report that was not decided: the named field of a
/// malformed one, or the store's failure.
pub fn report_refusal(failure: sid_authn::grant::report::ReportFailure) -> Status {
    use sid_authn::grant::report::ReportFailure;
    match failure {
        ReportFailure::Missing(field) => missing_parameter(field),
        ReportFailure::Storage(e) => storage_failure(e),
    }
}

/// Carry the retry delay of `status` (RetryInfo) into `to` as `Retry-After`
/// seconds.
fn copy_retry_after(status: &Status, to: &mut MetadataMap) {
    let Some(delay) = extract_retry_delay(status) else {
        return;
    };
    // Round up: waiting less than asked would poll too early.
    let seconds = delay.as_secs() + u64::from(delay.subsec_nanos() > 0);
    to.insert(
        "retry-after",
        seconds
            .to_string()
            .parse()
            .expect("a number is a header value"),
    );
}

#[cfg(test)]
mod tests;
