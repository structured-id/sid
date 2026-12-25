// SPDX-License-Identifier: AGPL-3.0-only

use jiff::{SignedDuration, Timestamp};
use secrecy::SecretString;
use sid_core::models::{ProfileId, Session};

use super::*;
use crate::browser_session::BrowserCookie;

fn page() -> url::Origin {
    url::Url::parse("https://sid.example.com/account/login")
        .unwrap()
        .origin()
}

fn client(origins: &[&str], page: Option<&url::Origin>) -> Result<CeremonyClient, NotSignInPage> {
    ceremony_client(origins.iter().copied().map(Some), page)
}

/// A request without `Origin` is a native client, with or without a page.
#[test]
fn no_origin_is_a_native_client() {
    assert_eq!(client(&[], Some(&page())).unwrap(), CeremonyClient::Native);
    assert_eq!(client(&[], None).unwrap(), CeremonyClient::Native);
}

/// Exactly the sign-in page's `Origin` is the browser.
#[test]
fn sign_in_page_origin_is_the_browser() {
    assert_eq!(
        client(&["https://sid.example.com"], Some(&page())).unwrap(),
        CeremonyClient::Browser
    );
}

/// Any other browser request is refused, never answered as a native client:
/// another origin, `null`, a repeated `Origin`, one that is not text, or no
/// configured page.
#[test]
fn other_browser_requests_are_refused() {
    for origins in [
        vec!["https://evil.example.com"],
        vec!["null"],
        vec!["https://sid.example.com", "https://sid.example.com"],
        vec!["https://sid.example.com:8443"],
    ] {
        assert!(
            client(&origins, Some(&page())).is_err(),
            "{origins:?} was accepted"
        );
    }
    assert!(ceremony_client([None], Some(&page())).is_err());
    assert!(client(&["https://sid.example.com"], None).is_err());
}

/// The cookie goes into `set-cookie`, the token into `authorization` with
/// the refresh generation encoded beside it, and nothing anywhere else.
#[test]
fn each_credential_names_its_header() {
    let (name, value, refresh) = Delivery::Cookie("__Host-sid_session=x".into()).header();
    assert_eq!(
        (name, value.as_str()),
        ("set-cookie", "__Host-sid_session=x")
    );
    assert!(refresh.is_none());

    let (name, value, refresh) = Delivery::bearer(SecretString::from("token")).header();
    assert_eq!((name, value.as_str()), ("authorization", "Bearer token"));
    assert!(refresh.is_none());

    let set = NativeCredentialSet {
        refresh_credentials: vec!["a".into(), "b".into()],
        expires_in: 3600,
        redelivery_window: 30,
    };
    let (_, _, refresh) = Delivery::Bearer {
        token: SecretString::from("token"),
        refresh: Some(set.clone()),
    }
    .header();
    let decoded = NativeCredentialSet::decode(refresh.unwrap().as_slice()).unwrap();
    assert_eq!(decoded, set);
}

/// The cookie's lifetime is what remains of the session when the credential
/// is delivered, after the session is stored: time spent storing it never
/// lets the cookie outlive the session.
#[test]
fn cookie_lifetime_is_taken_at_delivery() {
    let cookie = BrowserCookie::new("__Host-sid_account").unwrap();
    let mut session = Session::new(
        ProfileId::generate(),
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    let credential = BrowserCredential::bind(&mut session, &cookie);
    // The session being stored.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    // Sampled before delivery: what remains then bounds what delivery takes,
    // and lies a whole second below a lifetime taken at bind time.
    let remaining = session
        .expires_at
        .duration_since(Timestamp::now())
        .as_secs();
    let signed = credential.signed_in(&cookie, &session);
    assert!(
        signed.expires_in <= remaining,
        "the cookie lives {}s, the session {remaining}s",
        signed.expires_in
    );
}

/// The browser's cookie carries a fresh secret whose hash the session now
/// stores, for the session's remaining lifetime.
#[test]
fn browser_sign_in_binds_the_cookie_to_the_session() {
    let cookie = BrowserCookie::new("__Host-sid_account").unwrap();
    let mut session = Session::new(
        ProfileId::generate(),
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    assert!(session.browser_secret_hash.is_none());

    let signed = BrowserCredential::bind(&mut session, &cookie).signed_in(&cookie, &session);
    assert_eq!(signed.session_id, session.id);
    assert!(
        (3590..=3600).contains(&signed.expires_in),
        "{}",
        signed.expires_in
    );
    let Delivery::Cookie(set) = &signed.delivery else {
        panic!("a browser gets a cookie");
    };
    assert!(set.starts_with("__Host-sid_account="), "{set}");
    assert!(
        set.ends_with(&format!("Max-Age={}", signed.expires_in)),
        "{set}"
    );
    let pair = set.split(';').next().unwrap();
    let secret = cookie.secret([pair]).expect("the cookie holds a secret");
    assert_eq!(
        session.browser_secret_hash,
        Some(cookie.session_hash(&secret))
    );

    let mut again = session.clone();
    BrowserCredential::bind(&mut again, &cookie);
    assert_ne!(again.browser_secret_hash, session.browser_secret_hash);
}

/// A session is found only by the cookie of the issuer it was bound at: the
/// same secret under another issuer's cookie name presents another hash.
/// Bug prevented: a secret copied into a second issuer's cookie would open
/// the first issuer's session there.
#[test]
fn a_secret_presents_its_session_only_in_the_cookie_it_was_bound_to() {
    let bound = BrowserCookie::new("__Host-sid_session-a").unwrap();
    let other = BrowserCookie::new("__Host-sid_session-b").unwrap();
    let mut session = Session::new(
        ProfileId::generate(),
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    let signed = BrowserCredential::bind(&mut session, &bound).signed_in(&bound, &session);
    let Delivery::Cookie(set) = &signed.delivery else {
        panic!("a browser gets a cookie");
    };
    let pair = set.split(';').next().unwrap();
    assert_eq!(
        bound.presented_session([pair]),
        session.browser_secret_hash,
        "its own cookie finds the session"
    );
    assert_eq!(other.presented_session([pair]), None);

    let moved = pair.replacen(bound.name(), other.name(), 1);
    let presented = other.presented_session([moved.as_str()]);
    assert!(presented.is_some(), "a well-formed secret");
    assert_ne!(presented, session.browser_secret_hash);
}

fn keys() -> sid_keys::SoftwareKeyManager {
    sid_keys::SoftwareKeyManager::new(
        secrecy::SecretBox::new(Box::new([9u8; 32])),
        vec![sid_keys::KeyVersionParams::new(1, vec![1u8; 16], "key-v1")],
        std::sync::Arc::new(sid_crypto::RustCryptoPrimitives::new()),
    )
    .unwrap()
}

/// A delivery kept for a lost response ends with the session it delivers
/// when the operation would keep it longer, and the end it reports is the
/// one it was sealed with: the operation's result is kept exactly as long.
/// Bug prevented: each authority bounded the retention itself, so the
/// sealed answer and the kept result could disagree or outlive the session.
#[tokio::test]
async fn a_retained_delivery_ends_no_later_than_its_session() {
    let keys = keys();
    let session_end = Timestamp::now() + SignedDuration::from_mins(5);
    let mut session = Session::new(ProfileId::generate(), None, session_end);
    let credential = BrowserCredential::bind(&mut session, &BrowserCookie::default());

    let later = Timestamp::now() + SignedDuration::from_hours(1);
    let (sealed, until) = credential
        .retain(&keys, "context", &session, later)
        .await
        .unwrap();
    assert_eq!(until, session_end);
    let opened = RetainedDelivery::open(&keys, "context", &sealed)
        .await
        .unwrap();
    assert_eq!(opened.deadline, until);

    let sooner = Timestamp::now() + SignedDuration::from_mins(1);
    let token = SecretString::from("token".to_string());
    let (sealed, until) = retain_bearer(
        &keys,
        "context",
        &session,
        BearerCredential {
            token: &token,
            token_expires_at: later,
            refresh: None,
        },
        sooner,
    )
    .await
    .unwrap();
    assert_eq!(until, sooner, "an earlier operation end is kept");
    let opened = RetainedDelivery::open(&keys, "context", &sealed)
        .await
        .unwrap();
    assert_eq!(opened.deadline, sooner);
}

/// Binding a browser gives the session its own CSRF token, and a new
/// sign-in a new one: a replaced session's token is not carried over.
#[test]
fn browser_sign_in_gives_the_session_a_csrf_token() {
    let mut session = Session::new(
        ProfileId::generate(),
        None,
        Timestamp::now() + SignedDuration::from_hours(1),
    );
    assert!(session.browser_csrf.is_none());
    BrowserCredential::bind(&mut session, &BrowserCookie::default());
    let first = session.browser_csrf.expect("bound session has a token");
    BrowserCredential::bind(&mut session, &BrowserCookie::default());
    assert_ne!(session.browser_csrf, Some(first));
}
