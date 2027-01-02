use super::*;

use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::EncodePrivateKey;
use serde_json::json;
use sid_plugin::InProcessCeremonyState;

const CLIENT: &str = "platform-recipient";
const SECRET: &str = "the-client-secret-of-the-recipient-0123456789";
const REDIRECT: &str = "https://platform.sid.example.com/i/p/auth/federation/callback";
const CONTINUATION: &str = "https://platform.sid.example.com/i/p/oauth2/authorize?request_uri=x";

/// What the test issuer answers its token endpoint with, and what it checks.
#[derive(Default)]
struct Issued {
    /// The ID Token a valid exchange returns.
    id_token: Option<String>,
    /// The PKCE challenge of the request the code was issued for.
    challenge: Option<String>,
    /// Exchanges the token endpoint served.
    exchanges: usize,
    /// The failure the issuer answers with, if any.
    fault: Fault,
}

/// A failure of the test issuer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Fault {
    #[default]
    None,
    /// The token endpoint takes the code and answers nothing usable.
    TokenServerError,
    /// No connection to the token endpoint is made.
    TokenUnreachable,
    /// The key set is not answered.
    KeysDown,
    /// The token endpoint answers correctly, but only after this long.
    TokenSlow(Duration),
    /// The token endpoint answers tokens without an ID Token.
    NoIdToken,
}

/// A trusted issuer in this process: its metadata, key set and token
/// endpoint, signing with one ES256 key.
struct TestIssuer {
    issuer: String,
    encoding: EncodingKey,
    issued: Arc<Mutex<Issued>>,
    metadata: IssuerMetadata,
    keys: JwkSet,
}

/// What a relying party reaches a [`TestIssuer`] through.
struct Transport {
    metadata: IssuerMetadata,
    keys: JwkSet,
    issued: Arc<Mutex<Issued>>,
}

impl Transport {
    fn fault(&self) -> Fault {
        self.issued.lock().unwrap().fault
    }
}

impl TestIssuer {
    async fn start() -> Self {
        let secret = p256::SecretKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
        let point = secret.public_key().to_sec1_point(false);
        let encoding = EncodingKey::from_ec_der(secret.to_pkcs8_der().unwrap().as_bytes());
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        });
        // Each test issuer has an identifier of its own.
        let issuer = format!(
            "https://source.sid.example.com/i/{:032x}",
            rand::random::<u128>()
        );
        let metadata = IssuerMetadata {
            issuer: issuer.clone(),
            authorization_endpoint: format!("{issuer}/oauth2/authorize"),
            id_token_algorithms: vec!["ES256".into()],
        };
        Self {
            issuer,
            encoding,
            issued: Arc::default(),
            metadata,
            keys: serde_json::from_value(json!({ "keys": [jwk] })).unwrap(),
        }
    }

    /// This issuer as its relying parties call it.
    fn transport(&self) -> Arc<Transport> {
        Arc::new(Transport {
            metadata: self.metadata.clone(),
            keys: self.keys.clone(),
            issued: self.issued.clone(),
        })
    }

    fn trusted(&self) -> TrustedIssuer {
        TrustedIssuer {
            issuer: self.issuer.clone(),
            client_id: CLIENT.into(),
            client_secret: SecretString::from(SECRET.to_owned()),
        }
    }

    /// Issue the code for the authorization request `url`: its token
    /// endpoint answers with an ID Token carrying `claims` over the defaults
    /// (this issuer, this client, the request's nonce).
    fn issue_for(&self, url: &str, claims: serde_json::Value) {
        let url = reqwest::Url::parse(url).unwrap();
        let param = |name: &str| {
            url.query_pairs()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.into_owned())
        };
        let now = jsonwebtoken::get_current_timestamp();
        let mut all = json!({
            "iss": self.issuer,
            "sub": "0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e",
            "aud": CLIENT,
            "exp": now + 300,
            "iat": now,
            "auth_time": now - 60,
            "nonce": param("nonce").unwrap(),
        });
        // A null override leaves the claim out of the token.
        for (k, v) in claims.as_object().unwrap() {
            if v.is_null() {
                all.as_object_mut().unwrap().remove(k);
            } else {
                all[k] = v.clone();
            }
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("k1".into());
        let mut issued = self.issued.lock().unwrap();
        issued.id_token = Some(jsonwebtoken::encode(&header, &all, &self.encoding).unwrap());
        issued.challenge = param("code_challenge");
    }

    fn exchanges(&self) -> usize {
        self.issued.lock().unwrap().exchanges
    }

    fn fail(&self, fault: Fault) {
        self.issued.lock().unwrap().fault = fault;
    }
}

#[async_trait::async_trait]
impl EntryIssuers for Transport {
    async fn metadata(&self, _: &str) -> Result<IssuerMetadata, String> {
        Ok(self.metadata.clone())
    }

    async fn keys(&self, _: &str) -> Result<JwkSet, String> {
        match self.fault() {
            Fault::KeysDown => Err("the key set is away".into()),
            _ => Ok(self.keys.clone()),
        }
    }

    /// The client authenticates with its secret and proves the request's
    /// PKCE verifier (RFC 7636 §4.6).
    async fn redeem(&self, client: &TrustedIssuer, code: &EntryCode<'_>) -> Redemption {
        let fault = self.fault();
        if fault == Fault::TokenUnreachable {
            return Redemption::NotSent("no connection".into());
        }
        // Taken when it arrives, whatever becomes of its answer.
        self.issued.lock().unwrap().exchanges += 1;
        if let Fault::TokenSlow(delay) = fault {
            tokio::time::sleep(delay).await;
        }
        let issued = self.issued.lock().unwrap();
        if fault == Fault::TokenServerError {
            return Redemption::Unknown("the token endpoint failed".into());
        }
        if client.client_id != CLIENT || client.client_secret.expose_secret() != SECRET {
            return Redemption::Refused("invalid_client".into());
        }
        let proved = Some(pkce_challenge(code.code_verifier)) == issued.challenge;
        match &issued.id_token {
            _ if fault == Fault::NoIdToken => Redemption::NoIdToken,
            Some(id_token) if proved && code.redirect_uri == REDIRECT => {
                Redemption::Answered(SecretString::from(id_token.clone()))
            }
            _ => Redemption::Refused("invalid_grant".into()),
        }
    }
}

fn entry(issuer: &TestIssuer) -> FederatedEntry {
    entry_on(issuer, Arc::new(InProcessCeremonyState::new()))
}

/// The relying party of `issuer` over `ceremonies`, which other relying
/// parties may share.
fn entry_on(issuer: &TestIssuer, ceremonies: Arc<dyn CeremonyStateStore>) -> FederatedEntry {
    FederatedEntry::new(
        issuer.trusted(),
        issuer.transport(),
        ceremonies,
        crate::test_support::key_manager(),
        BrowserCookie::new("__Host-sid_platform").unwrap(),
    )
}

/// An entry started in one browser: the authorization URL it goes to and
/// the `Cookie` header that browser then sends back.
struct Browser {
    url: String,
    cookie: String,
}

impl Browser {
    fn of(started: Started) -> Self {
        let cookie = started.set_cookie.split(';').next().unwrap().to_owned();
        Self {
            url: started.authorization_url,
            cookie,
        }
    }

    fn state(&self) -> String {
        state_of(&self.url)
    }

    /// Complete the entry this browser started with `code` at `redirect`.
    async fn complete(
        &self,
        entry: &FederatedEntry,
        code: &str,
        redirect: &str,
    ) -> Result<Returned, EntryError> {
        entry
            .complete(&self.state(), [self.cookie.as_str()], code, redirect)
            .await
    }
}

async fn begin(entry: &FederatedEntry, request: &EntryRequest) -> Browser {
    Browser::of(
        entry
            // An ordinary entry: no signer, so no held answer of any form.
            .start::<()>(REDIRECT, CONTINUATION, request, None, None)
            .await
            .unwrap(),
    )
}

/// Signs every entry's disclosure request as the statement of its entry,
/// keeping what it was asked to sign.
#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<String>>);

/// The digest the recorder names every request by.
const SIGNED: [u8; 32] = [6; 32];

#[async_trait::async_trait]
impl EntrySigner for Recorder {
    // This recorder's held answer is the condition it keeps, as given.
    type Held = [u8];

    async fn disclosure_request(
        &self,
        entry: &SignedEntry<'_, [u8]>,
    ) -> Result<SignedRequest, String> {
        let signed = json!({
            "payload": format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{:?}",
                entry.issuer,
                entry.client_id,
                entry.redirect_uri,
                entry.nonce,
                entry.state,
                entry.code_challenge,
                entry.not_after.as_second(),
                entry.claims.len(),
                entry.invitation
            ),
            "signatures": [],
        });
        self.0.lock().unwrap().push(signed.to_string());
        // A held answer offered is kept as the entry's condition, as given.
        Ok(SignedRequest {
            statement: serde_json::to_vec(&signed).unwrap(),
            digest: SIGNED,
            condition: entry.held_answer.map(<[u8]>::to_vec),
        })
    }
}

// With a signer, the authorization request carries the site's statement for
// exactly that entry (its issuer, client, redirect URI, nonce, state and
// PKCE challenge) in the presentation claim's request, for the empty set of
// claims too; without one it carries no claims request. Bug prevented: an
// entry whose requirements an issuer could not tell from the browser's, or
// a site entry that drops its statement when it asks for nothing.
#[tokio::test]
async fn a_site_entry_carries_its_signed_disclosure_request() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let recorder = Recorder::default();
    for request in [
        EntryRequest::default(),
        EntryRequest {
            claims: vec![sid_core::models::consent::ClaimRequest::required(
                "given_name",
                sid_core::models::consent::ClaimType::Data,
            )],
            invitation: Some(sid_core::models::InviteId::generate()),
            ..EntryRequest::default()
        },
    ] {
        let started = entry
            .start(REDIRECT, CONTINUATION, &request, Some(&recorder), None)
            .await
            .unwrap();
        let url = reqwest::Url::parse(&started.authorization_url).unwrap();
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        let claims: serde_json::Value = serde_json::from_str(&query["claims"]).unwrap();
        let carried = &claims["id_token"][PRESENTATION_CLAIM];
        assert_eq!(carried["essential"], json!(true));
        let signed = carried[DISCLOSURE_REQUEST_MEMBER]["payload"]
            .as_str()
            .unwrap()
            .to_owned();
        let parts: Vec<&str> = signed.split('|').collect();
        assert_eq!(parts[0], entry.issuer());
        assert_eq!(parts[2], REDIRECT);
        assert_eq!(parts[3], query["nonce"]);
        assert_eq!(parts[4], query["state"]);
        assert_eq!(parts[5], query["code_challenge"]);
        assert_eq!(parts[7], request.claims.len().to_string());
        assert_eq!(parts[8], format!("{:?}", request.invitation));
    }
    assert_eq!(recorder.0.lock().unwrap().len(), 2);

    let started = entry
        .start::<()>(REDIRECT, CONTINUATION, &EntryRequest::default(), None, None)
        .await
        .unwrap();
    let url = reqwest::Url::parse(&started.authorization_url).unwrap();
    assert!(!url.query_pairs().any(|(name, _)| name == "claims"));
}

fn state_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap()
}

// A started entry asks the issuer for its subject with S256 PKCE, a nonce,
// and the requested assurance and authentication age; its return is
// exchanged with the client's Basic credentials and yields the subject, the
// issuer's evidence and the continuation.
#[tokio::test]
async fn an_entry_returns_the_subject_and_its_evidence() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    // Retained with the entry exactly as asked, claims included.
    let request = EntryRequest {
        acr: Some(AuthLevel::Elevated),
        max_age: Some(Duration::from_secs(300)),
        // The continued use too, never sent to the issuer.
        use_scope: Some([3; 32]),
        // For the requesting site's signer alone: this entry has none.
        invitation: Some(sid_core::models::InviteId::generate()),
        claims: vec![sid_core::models::consent::ClaimRequest::required(
            "given_name",
            sid_core::models::consent::ClaimType::Data,
        )],
    };
    let browser = begin(&entry, &request).await;
    let url = browser.url.clone();
    let parsed = reqwest::Url::parse(&url).unwrap();
    let params: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert!(url.starts_with(&format!("{}/oauth2/authorize?", issuer.issuer)));
    assert_eq!(params["response_type"], "code");
    assert_eq!(params["client_id"], CLIENT);
    assert_eq!(params["redirect_uri"], REDIRECT);
    assert_eq!(params["scope"], "openid");
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(params["acr_values"], "urn:sid:acr:elevated");
    assert_eq!(params["max_age"], "300");

    let auth_time = jsonwebtoken::get_current_timestamp() - 30;
    issuer.issue_for(
        &url,
        json!({ "acr": "urn:sid:acr:elevated", "amr": ["hwk", "user"], "auth_time": auth_time }),
    );
    let returned = browser
        .complete(&entry, "the-code", REDIRECT)
        .await
        .unwrap();
    assert_eq!(returned.subject, "0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e");
    assert_eq!(returned.continuation, CONTINUATION);
    assert_eq!(
        returned.evidence,
        AcceptedEvidence {
            acr: Some(AuthLevel::Elevated),
            amr: vec!["hwk".into(), "user".into()],
            auth_time: Timestamp::from_second(auth_time as i64).unwrap(),
        }
    );
    // The token carried no Binding presentation: none is returned, and the
    // issuer's signature on the token is not offered in its place.
    assert_eq!(returned.presentation, None);
}

fn nonce_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "nonce")
        .map(|(_, v)| v.into_owned())
        .unwrap()
}

// A SID issuer returns the presentation of the Binding it signed in as an
// ID Token claim. The return hands it to the caller as received, with what
// the caller must verify it against: the entry's nonce as the challenge and
// the entry's redirect URI as the verifier context. A retry of the return
// gets the same. Bug prevented: the holder's proof dropped at the return,
// or checked against a challenge or address the returned token chose.
#[tokio::test]
async fn a_return_hands_over_the_presentation_and_what_it_answers() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let browser = begin(&entry, &EntryRequest::default()).await;
    let presentation = json!({
        "payload": "eyJ0eXBlIjoiU0lEQmluZGluZ1ByZXNlbnRhdGlvbiJ9",
        "signatures": [{ "protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "c2ln" }],
    });
    issuer.issue_for(
        &browser.url,
        json!({ PRESENTATION_CLAIM: presentation.clone() }),
    );
    let returned = browser
        .complete(&entry, "the-code", REDIRECT)
        .await
        .unwrap();
    let carried: serde_json::Value =
        serde_json::from_slice(returned.presentation.as_deref().expect("a presentation")).unwrap();
    assert_eq!(carried, presentation);
    assert_eq!(returned.challenge, nonce_of(&browser.url));
    assert_eq!(returned.verifier_context, REDIRECT);

    let again = browser
        .complete(&entry, "the-code", REDIRECT)
        .await
        .unwrap();
    assert_eq!(again, returned);
}

// The presentation claim is a JSON object. Bug prevented: text or a number
// in its place passed on as if a holder had signed something.
#[tokio::test]
async fn a_presentation_claim_that_is_not_an_object_fails_the_entry() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    for claim in [json!("a-compact-jws"), json!(1), json!([])] {
        let browser = begin(&entry, &EntryRequest::default()).await;
        issuer.issue_for(&browser.url, json!({ PRESENTATION_CLAIM: claim.clone() }));
        let refused = browser.complete(&entry, "the-code", REDIRECT).await;
        assert!(
            matches!(refused, Err(EntryError::Token(_))),
            "{claim}: {refused:?}"
        );
    }
}

// The return hands over the confirmation of the invitation its entry named,
// in the form it came, with the digest of the request the site signed for
// this entry; a retry gets the same, and a value of neither form fails the
// entry. Bug prevented: a confirmation the caller cannot hold to this very
// sign-in, or one lost when the return is repeated.
#[tokio::test]
async fn a_return_hands_over_the_invitations_confirmation() {
    use sid_core::models::{InvitationConfirmation, InviteId};
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let recorder = Recorder::default();
    let invitation = InviteId::generate();
    let request = EntryRequest {
        invitation: Some(invitation),
        ..EntryRequest::default()
    };
    let begin = || async {
        Browser::of(
            entry
                .start(REDIRECT, CONTINUATION, &request, Some(&recorder), None)
                .await
                .unwrap(),
        )
    };
    for confirmation in [
        InvitationConfirmation::Issuer(invitation),
        InvitationConfirmation::Site(br#"{"payload":"e30","signatures":[]}"#.to_vec()),
    ] {
        let browser = begin().await;
        issuer.issue_for(
            &browser.url,
            json!({ INVITATION_CONFIRMATION_CLAIM: confirmation.claim().unwrap() }),
        );
        let returned = browser.complete(&entry, "c", REDIRECT).await.unwrap();
        assert_eq!(returned.invitation_confirmation, Some(confirmation));
        assert_eq!(returned.signed, Some(SIGNED));
        let again = browser.complete(&entry, "c", REDIRECT).await.unwrap();
        assert_eq!(again, returned);
    }

    let browser = begin().await;
    issuer.issue_for(&browser.url, json!({ INVITATION_CONFIRMATION_CLAIM: 1 }));
    let refused = browser.complete(&entry, "c", REDIRECT).await;
    assert!(matches!(refused, Err(EntryError::Token(_))), "{refused:?}");
}

// A return names what its entry asked the issuer for, so the caller can tell
// a return to its own stronger request from the first one and never asks
// again in a loop.
#[tokio::test]
async fn a_return_names_what_its_entry_requested() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    for request in [
        EntryRequest::default(),
        EntryRequest {
            acr: Some(AuthLevel::Standard),
            ..EntryRequest::default()
        },
        EntryRequest {
            acr: Some(AuthLevel::Elevated),
            max_age: Some(Duration::from_secs(0)),
            use_scope: Some([4; 32]),
            invitation: Some(sid_core::models::InviteId::generate()),
            claims: vec![sid_core::models::consent::ClaimRequest::optional(
                "phone_number",
                sid_core::models::consent::ClaimType::Data,
            )],
        },
    ] {
        let browser = begin(&entry, &request).await;
        issuer.issue_for(&browser.url, json!({}));
        let returned = browser.complete(&entry, "c", REDIRECT).await.unwrap();
        assert_eq!(returned.requested, request);
    }
}

// Regression guard: a return exchanges its code once. Repeating it in the
// same browser (its response was lost) returns the same entry without a
// second exchange; an unknown state and a return to another redirect URI
// complete nothing, and the last never reaches the token endpoint.
#[tokio::test]
async fn a_return_completes_once_and_only_at_its_redirect() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let browser = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&browser.url, json!({}));
    let first = browser.complete(&entry, "c", REDIRECT).await.unwrap();
    let again = browser.complete(&entry, "c", REDIRECT).await.unwrap();
    assert_eq!(again, first);
    assert_eq!(issuer.exchanges(), 1, "the code was redeemed twice");
    assert!(matches!(
        entry
            .complete("unknown", [browser.cookie.as_str()], "c", REDIRECT)
            .await,
        Err(EntryError::OtherBrowser)
    ));

    let other = begin(&entry, &EntryRequest::default()).await;
    let before = issuer.exchanges();
    assert!(matches!(
        other
            .complete(&entry, "c", "https://elsewhere.example/callback")
            .await,
        Err(EntryError::RedirectMismatch)
    ));
    assert_eq!(issuer.exchanges(), before);
    // The mismatched return consumed its state: the entry is over.
    assert!(matches!(
        other.complete(&entry, "c", REDIRECT).await,
        Err(EntryError::Unknown)
    ));
}

// Regression guard: relying parties of two issuers sharing one store and one
// sealing key never complete each other's entries. An entry started for
// issuer A and returned to B's relying party is refused before B's token
// endpoint sees A's code verifier, and stays A's to complete.
#[tokio::test]
async fn an_entry_completes_only_at_the_issuer_it_was_started_for() {
    let a = TestIssuer::start().await;
    let b = TestIssuer::start().await;
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let at_a = entry_on(&a, ceremonies.clone());
    let at_b = entry_on(&b, ceremonies);
    let browser = begin(&at_a, &EntryRequest::default()).await;
    a.issue_for(&browser.url, json!({}));
    b.issue_for(&browser.url, json!({}));
    let refused = browser.complete(&at_b, "c", REDIRECT).await;
    assert!(matches!(refused, Err(EntryError::Unknown)), "{refused:?}");
    assert_eq!(b.exchanges(), 0, "B's token endpoint saw A's entry");
    let returned = browser.complete(&at_a, "c", REDIRECT).await.unwrap();
    assert_eq!(returned.continuation, CONTINUATION);
}

// Two relying parties receive their returns at one redirect URI. The state
// of an entry names the route of the one that started it, so the receiver
// finds it; a state rewritten to name the other route selects a relying
// party that does not hold the entry and completes nothing. Bug prevented:
// a route in the state treated as authority, so a return could be completed
// through another issuer's relying party.
#[tokio::test]
async fn a_route_in_the_state_selects_and_authorizes_nothing() {
    let a = TestIssuer::start().await;
    let b = TestIssuer::start().await;
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let at_a = entry_on(&a, ceremonies.clone()).routed_by("aaaa");
    let at_b = entry_on(&b, ceremonies).routed_by("bbbb");
    let browser = begin(&at_a, &EntryRequest::default()).await;
    let state = browser.state();
    assert_eq!(route_of(&state), Some("aaaa"));
    a.issue_for(&browser.url, json!({}));
    b.issue_for(&browser.url, json!({}));

    // The same return with its state renamed to the other route.
    let renamed = state.replacen("aaaa", "bbbb", 1);
    assert_eq!(route_of(&renamed), Some("bbbb"));
    let cookies = [browser.cookie.as_str()];
    for forged in [&renamed, &state] {
        let refused = at_b.complete(forged, cookies, "c", REDIRECT).await;
        assert!(
            matches!(refused, Err(EntryError::Unknown | EntryError::OtherBrowser)),
            "{refused:?}"
        );
    }
    assert_eq!(b.exchanges(), 0, "B's token endpoint saw A's entry");
    let returned = browser.complete(&at_a, "c", REDIRECT).await.unwrap();
    assert_eq!(returned.continuation, CONTINUATION);

    // A relying party that names no route starts entries whose state names
    // none.
    let plain = entry(&a);
    let unrouted = begin(&plain, &EntryRequest::default()).await;
    assert_eq!(route_of(&unrouted.state()), None);
}

// Regression guard: an ID Token of another issuer, for another audience or
// another nonce is refused (OpenID Connect Core 1.0 §3.1.3.7).
#[tokio::test]
async fn a_token_not_for_this_entry_is_refused() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    for (case, claims) in [
        (
            "issuer",
            json!({ "iss": "https://other.example/i/central" }),
        ),
        ("audience", json!({ "aud": "another-client" })),
        ("nonce", json!({ "nonce": "another-nonce" })),
    ] {
        let browser = begin(&entry, &EntryRequest::default()).await;
        issuer.issue_for(&browser.url, claims);
        let refused = browser.complete(&entry, "c", REDIRECT).await;
        assert!(
            matches!(refused, Err(EntryError::Token(_))),
            "{case}: {refused:?}"
        );
    }
}

// Regression guard: every return needs the real authentication time: an ID
// Token without auth_time is refused, with or without a max_age request,
// since the session it admits would otherwise record an invented one.
#[tokio::test]
async fn auth_time_is_required() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    for request in [
        EntryRequest {
            max_age: Some(Duration::from_secs(60)),
            ..EntryRequest::default()
        },
        EntryRequest::default(),
    ] {
        let browser = begin(&entry, &request).await;
        issuer.issue_for(&browser.url, json!({ "auth_time": null }));
        let refused = browser.complete(&entry, "c", REDIRECT).await;
        assert!(
            matches!(refused, Err(EntryError::Token(_))),
            "{request:?}: {refused:?}"
        );
    }
}

// Regression guard: only a shared SID ACR URN is a level. A plain level name,
// another issuer's ACR and a missing ACR return evidence attesting none.
#[tokio::test]
async fn only_a_sid_acr_urn_is_a_level() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    for acr in [json!("standard"), json!("urn:other:acr:gold"), json!(null)] {
        let browser = begin(&entry, &EntryRequest::default()).await;
        issuer.issue_for(&browser.url, json!({ "acr": acr }));
        let returned = browser.complete(&entry, "c", REDIRECT).await.unwrap();
        assert_eq!(returned.evidence.acr, None, "{acr}");
        assert_eq!(
            returned.evidence.authentication(Timestamp::now()),
            None,
            "{acr}"
        );
    }
}

// An exchange whose outcome is unknown (the issuer took the code and answered
// a server error) is never repeated: the return and every retry of it are
// ambiguous, and the issuer sees one exchange. Each answer carries what the
// entry asked for (its claims, level and age), so the new entry asks for the
// same. Bug prevented: a lost exchange restarting with nothing asked, so a
// required claim, level or age silently dropped.
#[tokio::test]
async fn an_exchange_of_unknown_outcome_is_never_repeated() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let asked = EntryRequest {
        acr: Some(AuthLevel::Elevated),
        max_age: Some(Duration::from_secs(120)),
        use_scope: Some([5; 32]),
        invitation: Some(sid_core::models::InviteId::generate()),
        claims: vec![sid_core::models::consent::ClaimRequest::required(
            "given_name",
            sid_core::models::consent::ClaimType::Data,
        )],
    };
    let browser = begin(&entry, &asked).await;
    issuer.issue_for(&browser.url, json!({}));
    issuer.fail(Fault::TokenServerError);
    for _ in 0..2 {
        match browser.complete(&entry, "c", REDIRECT).await {
            // Sign-in starts anew where the entry would have continued,
            // asking for the same.
            Err(EntryError::Ambiguous {
                continuation,
                request,
            }) => {
                assert_eq!(continuation, CONTINUATION);
                assert_eq!(request, asked);
            }
            other => panic!("{other:?}"),
        }
        issuer.fail(Fault::None);
    }
    assert_eq!(issuer.exchanges(), 1);
}

// A code the issuer refused ends its entry: the return is told so, never that
// it may be tried again, and its repeat finds no entry. Bug prevented: a
// refusal reported as an outage, so the browser kept repeating a return whose
// entry was already gone.
#[tokio::test]
async fn a_refused_code_ends_the_entry() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    // The issuer issued no code for this entry.
    let browser = begin(&entry, &EntryRequest::default()).await;
    let refused = browser.complete(&entry, "c", REDIRECT).await;
    assert!(
        matches!(refused, Err(EntryError::Refused(_))),
        "{refused:?}"
    );
    assert!(matches!(
        browser.complete(&entry, "c", REDIRECT).await,
        Err(EntryError::Unknown)
    ));
    assert_eq!(issuer.exchanges(), 1);
}

// A token request that never reached the issuer leaves the code unspent: the
// return is retried and completes with one exchange.
#[tokio::test]
async fn an_unsent_exchange_is_retried() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let browser = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&browser.url, json!({}));
    issuer.fail(Fault::TokenUnreachable);
    assert!(matches!(
        browser.complete(&entry, "c", REDIRECT).await,
        Err(EntryError::Issuer(_))
    ));
    issuer.fail(Fault::None);
    browser.complete(&entry, "c", REDIRECT).await.unwrap();
    assert_eq!(issuer.exchanges(), 1);
}

// A token answer kept before its validation failed for want of keys is
// validated on retry without another exchange.
#[tokio::test]
async fn a_kept_answer_is_validated_on_retry_without_another_exchange() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let browser = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&browser.url, json!({}));
    issuer.fail(Fault::KeysDown);
    assert!(matches!(
        browser.complete(&entry, "c", REDIRECT).await,
        Err(EntryError::Issuer(_))
    ));
    issuer.fail(Fault::None);
    let returned = browser.complete(&entry, "c", REDIRECT).await.unwrap();
    assert_eq!(returned.continuation, CONTINUATION);
    assert_eq!(issuer.exchanges(), 1);
}

// A return resumed after its exchange keeps the entry's redirect binding: a
// repeat to another redirect URI gets no subject or evidence, and the
// bound return still completes. Before, only an unexchanged entry checked it.
#[tokio::test]
async fn a_resumed_return_keeps_its_redirect_binding() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let browser = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&browser.url, json!({}));
    browser.complete(&entry, "c", REDIRECT).await.unwrap();

    assert!(matches!(
        browser
            .complete(&entry, "c", "https://other.sid.example.com/callback")
            .await,
        Err(EntryError::RedirectMismatch)
    ));
    browser.complete(&entry, "c", REDIRECT).await.unwrap();
    assert_eq!(issuer.exchanges(), 1);
}

// Returns racing on several replicas exchange the code at most once and stay
// one entry: a return meeting a live exchange is told to retry, never that
// the outcome is lost, and its retry gets what the owning return got.
// Before, it was ambiguous, and the caller started a second sign-in while the
// first one completed.
#[tokio::test]
async fn racing_returns_exchange_at_most_once() {
    let issuer = TestIssuer::start().await;
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let replicas = [
        entry_on(&issuer, ceremonies.clone()),
        entry_on(&issuer, ceremonies),
    ];
    let browser = begin(&replicas[0], &EntryRequest::default()).await;
    issuer.issue_for(&browser.url, json!({}));
    let (a, b) = tokio::join!(
        browser.complete(&replicas[0], "c", REDIRECT),
        browser.complete(&replicas[1], "c", REDIRECT)
    );
    assert_eq!(issuer.exchanges(), 1);
    let mut completed = Vec::new();
    for (replica, result) in replicas.iter().zip([a, b]) {
        match result {
            Ok(returned) => completed.push(returned),
            Err(EntryError::InProgress) => {
                completed.push(browser.complete(replica, "c", REDIRECT).await.unwrap())
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(completed[0], completed[1]);
    assert_eq!(issuer.exchanges(), 1);
}

// A return reaching another replica while the first return's exchange is
// still running is told the exchange is in progress, not that its outcome is
// lost; once the exchange answered, the retry completes the same entry.
#[tokio::test]
async fn a_return_during_a_live_exchange_is_told_to_retry() {
    let issuer = TestIssuer::start().await;
    let ceremonies: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
    let replicas = [
        entry_on(&issuer, ceremonies.clone()),
        entry_on(&issuer, ceremonies),
    ];
    let browser = begin(&replicas[0], &EntryRequest::default()).await;
    issuer.issue_for(&browser.url, json!({}));
    issuer.fail(Fault::TokenSlow(Duration::from_millis(400)));
    let (owner, other) = tokio::join!(browser.complete(&replicas[0], "c", REDIRECT), async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        browser.complete(&replicas[1], "c", REDIRECT).await
    });
    assert!(matches!(other, Err(EntryError::InProgress)), "{other:?}");
    let owner = owner.unwrap();
    let retried = browser.complete(&replicas[1], "c", REDIRECT).await.unwrap();
    assert_eq!(owner, retried);
    assert_eq!(issuer.exchanges(), 1);
}

/// A shared store over which another return fences an entry off as soon as
/// one return took its exchange: the first successful replacement is
/// followed, before anything else reaches the store, by `interfere`; the
/// first read, by `after_read`.
struct FencedOff {
    inner: Arc<dyn CeremonyStateStore>,
    interfere: Mutex<Option<Interference>>,
    after_read: Mutex<Option<Interference>>,
}

type Fence = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// What another return does to the shared store under an entry's key.
type Interference = Box<
    dyn FnOnce(Arc<dyn CeremonyStateStore>, sid_core::models::CeremonyKey<'static>) -> Fence + Send,
>;

#[async_trait::async_trait]
impl sid_plugin::SingleUseAdmissions for FencedOff {
    async fn admit_once(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        ttl: std::time::Duration,
    ) -> sid_core::Result<bool> {
        self.inner.admit_once(namespace, key, ttl).await
    }
    async fn admit_for(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        holder: &[u8],
        ttl: std::time::Duration,
    ) -> sid_core::Result<bool> {
        self.inner.admit_for(namespace, key, holder, ttl).await
    }
}

#[async_trait::async_trait]
impl CeremonyStateStore for FencedOff {
    async fn put_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        value: &[u8],
        ttl: std::time::Duration,
    ) -> sid_core::Result<()> {
        self.inner
            .put_ceremony_state(namespace, key, value, ttl)
            .await
    }
    async fn take_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<Option<Vec<u8>>> {
        self.inner.take_ceremony_state(namespace, key).await
    }
    async fn read_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<Option<Vec<u8>>> {
        let read = self.inner.read_ceremony_state(namespace, key).await?;
        let interfere = self.after_read.lock().unwrap().take();
        if let Some(interfere) = interfere {
            interfere(self.inner.clone(), key.clone().into_owned()).await;
        }
        Ok(read)
    }
    async fn replace_ceremony_state(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        expected: &[u8],
        value: &[u8],
        ttl: std::time::Duration,
    ) -> sid_core::Result<bool> {
        let swapped = self
            .inner
            .replace_ceremony_state(namespace, key, expected, value, ttl)
            .await?;
        let interfere = if swapped {
            self.interfere.lock().unwrap().take()
        } else {
            None
        };
        if let Some(interfere) = interfere {
            interfere(self.inner.clone(), key.clone().into_owned()).await;
        }
        Ok(swapped)
    }
    async fn count_event(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        window: std::time::Duration,
    ) -> sid_core::Result<sid_plugin::CountedEvent> {
        self.inner.count_event(namespace, key, window).await
    }
    async fn uncount_event(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
        event: &sid_plugin::CountedEvent,
    ) -> sid_core::Result<()> {
        self.inner.uncount_event(namespace, key, event).await
    }
    async fn read_count(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<u64> {
        self.inner.read_count(namespace, key).await
    }
    async fn clear_count(
        &self,
        namespace: &str,
        key: &sid_core::models::CeremonyKey<'_>,
    ) -> sid_core::Result<()> {
        self.inner.clear_count(namespace, key).await
    }
    async fn purge_expired_ceremony_state(&self) -> sid_core::Result<u64> {
        self.inner.purge_expired_ceremony_state().await
    }
}

// A return that took the exchange but stalled before using it, while another
// return fenced the entry off as lost, never brings the entry back: the
// exchange it then makes is answered ambiguous like every other return, not
// completed. Before, it adopted the later state as its own and completed the
// abandoned entry while the browser was told to start again.
//
// Nor does a late refusal, an answer without an ID Token or a request that
// never left change what the other return recorded: before, a refusal removed
// the entry, and the browser told to start again found nothing to continue.
#[tokio::test]
async fn a_fenced_off_exchange_completes_nothing() {
    for (issued, fault) in [
        (true, Fault::None),
        (false, Fault::None),
        (true, Fault::NoIdToken),
        (true, Fault::TokenUnreachable),
    ] {
        let issuer = TestIssuer::start().await;
        let keys = crate::test_support::key_manager();
        let (entry, fenced) = interfered(&issuer, keys.clone());
        let browser = begin(&entry, &EntryRequest::default()).await;
        if issued {
            issuer.issue_for(&browser.url, json!({}));
        }
        issuer.fail(fault);
        *fenced.interfere.lock().unwrap() = Some(Box::new(move |ceremonies, key| {
            Box::pin(async move {
                let store: ChallengeStore<Progress> =
                    ChallengeStore::new(ceremonies, keys, NAMESPACE, PENDING_TTL);
                store
                    .insert(
                        &key,
                        &Progress::Ambiguous {
                            continuation: CONTINUATION.into(),
                            request: EntryRequest::default(),
                        },
                    )
                    .await
                    .unwrap();
            })
        }));

        for _ in 0..2 {
            match browser.complete(&entry, "c", REDIRECT).await {
                Err(EntryError::Ambiguous { continuation, .. }) => {
                    assert_eq!(continuation, CONTINUATION)
                }
                other => panic!("the fenced-off entry moved on {fault:?}: {other:?}"),
            }
        }
    }
}

/// The relying party of `issuer` over a store whose first replacement, taking
/// an entry's exchange, can be interfered with.
fn interfered(issuer: &TestIssuer, keys: Arc<dyn KeyManager>) -> (FederatedEntry, Arc<FencedOff>) {
    let fenced = Arc::new(FencedOff {
        inner: Arc::new(InProcessCeremonyState::new()),
        interfere: Mutex::new(None),
        after_read: Mutex::new(None),
    });
    let entry = FederatedEntry::new(
        issuer.trusted(),
        issuer.transport(),
        fenced.clone(),
        keys,
        BrowserCookie::new("__Host-sid_platform").unwrap(),
    );
    (entry, fenced)
}

/// A store that answers the replacement taking an exchange only after `delay`.
fn answered_after(delay: Duration) -> Option<Interference> {
    Some(Box::new(move |_, _| {
        Box::pin(async move { tokio::time::sleep(delay).await })
    }))
}

// An exchange ends within its lease however long recording the lease took:
// past it another return calls the exchange lost, and an answer used after
// that would complete an entry the browser was told to start again. Before,
// the exchange's time started only once the store had answered.
#[tokio::test(start_paused = true)]
async fn an_exchange_ends_within_its_lease() {
    let issuer = TestIssuer::start().await;
    let (entry, slow) = interfered(&issuer, crate::test_support::key_manager());
    let browser = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&browser.url, json!({}));
    issuer.fail(Fault::TokenSlow(Duration::from_secs(55)));
    *slow.interfere.lock().unwrap() = answered_after(Duration::from_secs(40));

    let started = tokio::time::Instant::now();
    let lost = browser.complete(&entry, "c", REDIRECT).await;
    assert!(
        matches!(lost, Err(EntryError::Ambiguous { .. })),
        "{lost:?}"
    );
    assert!(
        started.elapsed() < EXCHANGE_LEASE,
        "{:?}",
        started.elapsed()
    );
}

// A lease recorded so slowly that none of its time is left sends no code: the
// entry stays as it was, and the retry completes it with one exchange.
#[tokio::test(start_paused = true)]
async fn an_exchange_without_time_left_is_not_begun() {
    let issuer = TestIssuer::start().await;
    let (entry, slow) = interfered(&issuer, crate::test_support::key_manager());
    let browser = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&browser.url, json!({}));
    *slow.interfere.lock().unwrap() = answered_after(EXCHANGE_LEASE);

    let unsent = browser.complete(&entry, "c", REDIRECT).await;
    assert!(matches!(unsent, Err(EntryError::Issuer(_))), "{unsent:?}");
    assert_eq!(issuer.exchanges(), 0);
    browser.complete(&entry, "c", REDIRECT).await.unwrap();
    assert_eq!(issuer.exchanges(), 1);
}

// An exchange whose owner stopped (its process died mid-request) is known
// lost once its lease has run out: the next return records it ambiguous and
// never redeems the code again.
#[tokio::test]
async fn an_exchange_whose_owner_stopped_is_ambiguous_after_its_lease() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    // What the entry asked for survives its lost exchange.
    let asked = EntryRequest {
        claims: vec![sid_core::models::consent::ClaimRequest::required(
            "given_name",
            sid_core::models::consent::ClaimType::Data,
        )],
        invitation: Some(sid_core::models::InviteId::generate()),
        ..EntryRequest::default()
    };
    let browser = begin(&entry, &asked).await;
    issuer.issue_for(&browser.url, json!({}));
    let secret = entry
        .correlation(&browser.state())
        .secret([browser.cookie.as_str()])
        .unwrap();
    let key = entry.key(&browser.state(), &secret).into();
    let read = entry.pending.read_versioned(&key).await.unwrap().unwrap();
    let Progress::Pending(pending) = &read.value else {
        panic!("a started entry is pending");
    };
    let stopped = Progress::Exchanging {
        pending: pending.clone(),
        owned_until: Timestamp::now() - SignedDuration::from_secs(1),
    };
    assert!(
        entry
            .pending
            .replace(&key, &read, &stopped, pending.deadline)
            .await
            .unwrap()
            .is_some()
    );

    for _ in 0..2 {
        match browser.complete(&entry, "c", REDIRECT).await {
            Err(EntryError::Ambiguous {
                continuation,
                request,
            }) => {
                assert_eq!(continuation, CONTINUATION);
                assert_eq!(request, asked);
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(issuer.exchanges(), 0);
}

// A return's operation reference is stable for its entry and browser and
// differs between entries; its deadline is the one the entry started with.
#[tokio::test]
async fn a_return_names_its_operation_and_deadline() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let before = Timestamp::now();
    let first = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&first.url, json!({}));
    let returned = first.complete(&entry, "c", REDIRECT).await.unwrap();
    assert_eq!(
        first
            .complete(&entry, "c", REDIRECT)
            .await
            .unwrap()
            .operation,
        returned.operation
    );
    let ttl = SignedDuration::try_from(PENDING_TTL).unwrap();
    assert!(returned.deadline >= before + ttl && returned.deadline <= Timestamp::now() + ttl);

    let second = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&second.url, json!({}));
    assert_ne!(
        second
            .complete(&entry, "c", REDIRECT)
            .await
            .unwrap()
            .operation,
        returned.operation
    );
}

// A return completes only in the browser that started its entry (RFC 9700
// §4.7.1): the callback URL moved to a browser without the entry's cookie,
// or carrying another entry's, completes nothing, exchanges no code and
// leaves the entry to its own browser, which then completes it.
#[tokio::test]
async fn a_return_completes_only_in_the_browser_that_started_it() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let victim = begin(&entry, &EntryRequest::default()).await;
    let attacker = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&attacker.url, json!({}));

    let state = attacker.state();
    let foreign = format!(
        "{}={}",
        attacker.cookie.split('=').next().unwrap(),
        victim.cookie.split_once('=').unwrap().1
    );
    for cookies in [vec![], vec![victim.cookie.as_str()], vec![foreign.as_str()]] {
        let refused = entry.complete(&state, cookies.clone(), "c", REDIRECT).await;
        assert!(
            matches!(refused, Err(EntryError::OtherBrowser | EntryError::Unknown)),
            "{cookies:?}: {refused:?}"
        );
    }
    assert_eq!(
        issuer.exchanges(),
        0,
        "a code was exchanged in another browser"
    );

    let returned = attacker.complete(&entry, "c", REDIRECT).await.unwrap();
    assert_eq!(returned.continuation, CONTINUATION);
}

// A correlation cookie's name is recognized as one of its issuer's entries:
// the name a start sets is, while the session cookie itself, a sibling
// issuer's entry, a digest of another length or case and a longer name are
// not. An edge in front of the issuer forwards only these.
#[tokio::test]
async fn an_entry_cookie_is_recognized_by_its_name() {
    let issuer = TestIssuer::start().await;
    let started = entry(&issuer)
        .start::<()>(REDIRECT, CONTINUATION, &EntryRequest::default(), None, None)
        .await
        .unwrap();
    let name = started.set_cookie.split('=').next().unwrap();
    assert!(is_entry_cookie("__Host-sid_platform", name), "{name}");
    let digest = name.rsplit('-').next().unwrap();
    for other in [
        "__Host-sid_platform".to_owned(),
        format!("__Host-sid_platform2-entry-{digest}"),
        format!("__Host-sid_other-entry-{digest}"),
        format!("__Host-sid_platform-entry-{}", &digest[1..]),
        format!("__Host-sid_platform-entry-{digest}0"),
        // A fixed digest: an uppercased random one may hold only digits.
        "__Host-sid_platform-entry-ABCDEF0123456789".to_owned(),
        format!("__Host-sid_platform-entry-{}g", &digest[1..]),
        format!("__Host-sid_platform-other-{digest}"),
    ] {
        assert!(!is_entry_cookie("__Host-sid_platform", &other), "{other}");
    }
}

// Entries started together in two tabs each keep their own correlation
// cookie, named after the authority's cookie and bound to the browser.
#[tokio::test]
async fn entries_started_together_keep_their_own_cookies() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let first = entry
        .start::<()>(REDIRECT, CONTINUATION, &EntryRequest::default(), None, None)
        .await
        .unwrap();
    let second = entry
        .start::<()>(REDIRECT, CONTINUATION, &EntryRequest::default(), None, None)
        .await
        .unwrap();
    let name = |started: &Started| started.set_cookie.split('=').next().unwrap().to_owned();
    assert_ne!(name(&first), name(&second));
    assert!(name(&first).starts_with("__Host-sid_platform-entry-"));
    assert!(
        first
            .set_cookie
            .contains("Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600"),
        "{}",
        first.set_cookie
    );
    let (first, second) = (Browser::of(first), Browser::of(second));
    issuer.issue_for(&second.url, json!({}));
    second.complete(&entry, "c", REDIRECT).await.unwrap();
    issuer.issue_for(&first.url, json!({}));
    first.complete(&entry, "c", REDIRECT).await.unwrap();
    assert_eq!(
        entry.clear_cookie(&first.state()),
        format!(
            "{}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
            name_of(&first)
        )
    );
}

fn name_of(browser: &Browser) -> &str {
    browser.cookie.split('=').next().unwrap()
}

// An error return (the holder declined at the issuer) ends its entry and
// names where it was to continue, once: a repeat finds nothing, and no code
// is exchanged.
#[tokio::test]
async fn a_declined_entry_ends_and_names_its_continuation() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let browser = begin(&entry, &EntryRequest::default()).await;
    let state = browser.state();
    let cookies = [browser.cookie.as_str()];
    assert_eq!(
        entry.decline(&state, cookies, REDIRECT).await.unwrap(),
        CONTINUATION
    );
    assert!(matches!(
        entry.decline(&state, cookies, REDIRECT).await,
        Err(EntryError::Unknown)
    ));
    issuer.issue_for(&browser.url, json!({}));
    assert!(matches!(
        browser.complete(&entry, "c", REDIRECT).await,
        Err(EntryError::Unknown)
    ));
    assert_eq!(issuer.exchanges(), 0);
}

// Regression guard: a decline racing another return of the same entry ends
// it only as it read it. When the other return moved the entry on between
// the decline's read and its removal, the decline ends nothing and the
// other return keeps what it made of the entry; likewise at another
// redirect URI.
#[tokio::test]
async fn a_decline_never_ends_an_entry_another_return_moved_on() {
    for redirect in [REDIRECT, "https://elsewhere.example/callback"] {
        let issuer = TestIssuer::start().await;
        let inner: Arc<dyn CeremonyStateStore> = Arc::new(InProcessCeremonyState::new());
        let keys = crate::test_support::key_manager();
        let fenced = Arc::new(FencedOff {
            inner: inner.clone(),
            interfere: Mutex::new(None),
            after_read: Mutex::new(None),
        });
        let entry = FederatedEntry::new(
            issuer.trusted(),
            issuer.transport(),
            fenced.clone(),
            keys.clone(),
            BrowserCookie::new("__Host-sid_platform").unwrap(),
        );
        let browser = begin(&entry, &EntryRequest::default()).await;
        *fenced.after_read.lock().unwrap() = Some(Box::new(move |ceremonies, key| {
            Box::pin(async move {
                let store: ChallengeStore<Progress> =
                    ChallengeStore::new(ceremonies, keys, NAMESPACE, PENDING_TTL);
                store
                    .insert(
                        &key,
                        &Progress::Ambiguous {
                            continuation: CONTINUATION.into(),
                            request: EntryRequest::default(),
                        },
                    )
                    .await
                    .unwrap();
            })
        }));
        let declined = entry
            .decline(&browser.state(), [browser.cookie.as_str()], redirect)
            .await;
        assert!(matches!(declined, Err(EntryError::Unknown)), "{declined:?}");
        assert!(
            matches!(
                browser.complete(&entry, "c", REDIRECT).await,
                Err(EntryError::Ambiguous { .. })
            ),
            "the other return's progress was removed"
        );
    }
}

// Regression guard: only the browser that started an entry declines it, at
// its own redirect URI, before its code was exchanged. A decline without its
// cookie leaves it to its browser; one after the exchange leaves the
// admission its retry resumes.
#[tokio::test]
async fn a_decline_ends_only_its_own_unexchanged_entry() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let browser = begin(&entry, &EntryRequest::default()).await;
    let state = browser.state();
    for cookies in [vec![], vec!["__Host-sid_platform=other"]] {
        assert!(matches!(
            entry.decline(&state, cookies, REDIRECT).await,
            Err(EntryError::OtherBrowser)
        ));
    }
    issuer.issue_for(&browser.url, json!({}));
    let returned = browser.complete(&entry, "c", REDIRECT).await.unwrap();
    assert!(matches!(
        entry
            .decline(&state, [browser.cookie.as_str()], REDIRECT)
            .await,
        Err(EntryError::Unknown)
    ));
    assert_eq!(
        browser.complete(&entry, "c", REDIRECT).await.unwrap(),
        returned
    );

    let elsewhere = begin(&entry, &EntryRequest::default()).await;
    assert!(matches!(
        entry
            .decline(
                &elsewhere.state(),
                [elsewhere.cookie.as_str()],
                "https://elsewhere.example/callback"
            )
            .await,
        Err(EntryError::RedirectMismatch)
    ));
}

// Metadata served at an issuer's address is that issuer's only when it names
// exactly it (OpenID Connect Discovery 1.0 §4.3): under another identifier no
// entry starts and no key is read. Bug prevented: one issuer of a shared host
// answering for another, whose tokens would then be verified under its keys.
#[tokio::test]
async fn metadata_naming_another_issuer_is_refused() {
    let issuer = TestIssuer::start().await;
    let known = issuer.transport();
    assert_eq!(
        published_metadata(known.as_ref(), &issuer.issuer)
            .await
            .unwrap()
            .issuer,
        issuer.issuer
    );
    assert!(published_keys(known.as_ref(), &issuer.issuer).await.is_ok());

    // The same installation reached at an address of another issuer.
    let elsewhere = format!("{}0", issuer.issuer);
    let refused = published_keys(known.as_ref(), &elsewhere)
        .await
        .unwrap_err();
    assert!(refused.contains(&issuer.issuer), "{refused}");
    let mut trusted = issuer.trusted();
    trusted.issuer = elsewhere;
    let entry = FederatedEntry::new(
        trusted,
        known,
        Arc::new(InProcessCeremonyState::new()),
        crate::test_support::key_manager(),
        BrowserCookie::new("__Host-sid_platform").unwrap(),
    );
    assert!(matches!(
        entry
            .start::<()>(REDIRECT, CONTINUATION, &EntryRequest::default(), None, None)
            .await,
        Err(EntryError::Issuer(_))
    ));
}

// A token response without an ID Token ends the entry: the code is spent and
// nothing says who signed in.
#[tokio::test]
async fn an_answer_without_an_id_token_ends_the_entry() {
    let issuer = TestIssuer::start().await;
    let entry = entry(&issuer);
    let browser = begin(&entry, &EntryRequest::default()).await;
    issuer.issue_for(&browser.url, json!({}));
    issuer.fail(Fault::NoIdToken);
    assert!(matches!(
        browser.complete(&entry, "c", REDIRECT).await,
        Err(EntryError::Token(_))
    ));
    issuer.fail(Fault::None);
    assert!(matches!(
        browser.complete(&entry, "c", REDIRECT).await,
        Err(EntryError::Unknown)
    ));
    assert_eq!(issuer.exchanges(), 1);
}

// The issuing site beside a presentation is read as the x5c array it is
// sent as: its certificate first, the issuers above it after; none sent is
// none; anything else, a chain longer than an enrollment holds included, is
// refused rather than read as some other address. Bug prevented: a
// malformed value silently dropped or partly read, sending the status read
// to the wrong place.
#[test]
fn the_issuing_site_is_read_as_its_certificates() {
    assert_eq!(issuer_site(None).unwrap(), None);
    assert_eq!(
        issuer_site(Some(&json!(["MAA=", "MAEF"]))).unwrap(),
        Some(SiteEnrollment {
            certificate: vec![0x30, 0x00],
            chain: vec![vec![0x30, 0x01, 0x05]],
        })
    );
    let too_many = vec![json!("MAA="); sid_core::models::site_enrollment::MAX_CHAIN + 2];
    for malformed in [
        json!([]),
        json!("MAA="),
        json!(["MAA=", 5]),
        json!(["not base64!"]),
        json!(too_many),
    ] {
        assert!(
            matches!(issuer_site(Some(&malformed)), Err(EntryError::Token(_))),
            "{malformed}"
        );
    }
}
