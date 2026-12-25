use super::*;

fn url(s: &str) -> url::Url {
    url::Url::parse(s).unwrap()
}

fn cookie() -> BrowserCookie {
    BrowserCookie::default()
}

/// The cookie carries the secret with the host-only attributes, and parsing
/// it back yields the same secret, so the hash a session stores finds it.
#[test]
fn test_cookie_round_trips_the_secret() {
    let secret = BrowserSecret::generate();
    let set = cookie().set(&secret, 3600);
    let value = set
        .strip_prefix("__Host-sid_session=")
        .and_then(|rest| rest.split(';').next())
        .unwrap();
    // 32 bytes, base64url without padding.
    assert_eq!(value.len(), 43);
    assert!(set.ends_with("; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"));
    assert!(!set.contains("Domain"));

    let header = format!("theme=dark; __Host-sid_session={value}; lang=uk");
    let parsed = cookie().secret([header.as_str()]).unwrap();
    assert_eq!(parsed.hash(), secret.hash());
}

/// Authorities sharing a host each set, read and clear only their own
/// cookie: one authority's secret is never another's, whichever comes first.
#[test]
fn test_each_authority_reads_only_its_own_cookie() {
    let second = BrowserCookie::new("__Host-sid_second").unwrap();
    let (theirs, ours) = (BrowserSecret::generate(), BrowserSecret::generate());
    let theirs_pair = cookie().set(&theirs, 60);
    let ours_pair = second.set(&ours, 60);
    let header = format!(
        "{}; {}",
        theirs_pair.split(';').next().unwrap(),
        ours_pair.split(';').next().unwrap()
    );

    assert_eq!(
        second.secret([header.as_str()]).unwrap().hash(),
        ours.hash()
    );
    assert_eq!(
        cookie().secret([header.as_str()]).unwrap().hash(),
        theirs.hash()
    );
    assert!(ours_pair.starts_with("__Host-sid_second="));
    assert_eq!(
        second.clear(),
        "__Host-sid_second=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
    );
}

/// A cookie name keeps the `__Host-` prefix and is a token: anything else
/// would drop the host-only guarantee or break the header.
#[test]
fn test_cookie_name_is_a_host_only_token() {
    for bad in [
        "",
        "sid_session",
        "__Secure-sid",
        "__Host-",
        "__Host-a b",
        "__Host-a;b",
        "__Host-a=b",
        "__Host-é",
    ] {
        assert!(BrowserCookie::new(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        BrowserCookie::new("__Host-sid_second").unwrap().name(),
        "__Host-sid_second"
    );
    assert_eq!(cookie().name(), "__Host-sid_session");
}

/// An issuer's session cookie is named after its handle, so issuers sharing
/// a host never read each other's session, and no deployment value has to
/// copy the handle: a rebuilt installation's new issuer names its own.
#[test]
fn test_an_issuer_names_its_cookie_after_its_handle() {
    let handle = sid_core::models::IssuerHandle::parse("c33049901234268c3b5523658a5fb92b").unwrap();
    let other = sid_core::models::IssuerHandle::parse("790f3195782d0c14b8ead28374525367").unwrap();
    assert_eq!(
        BrowserCookie::for_issuer(&handle).name(),
        "__Host-sid_session-c33049901234268c3b5523658a5fb92b"
    );
    assert_ne!(
        BrowserCookie::for_issuer(&handle),
        BrowserCookie::for_issuer(&other)
    );
}

/// An issuer's cookie is recognized by its host-only and its widened name,
/// and nothing else is taken for one: not the unsuffixed cookie, a context
/// cookie named under a session's, or a malformed handle.
#[test]
fn test_an_issuers_cookie_is_known_by_its_name() {
    let handle = sid_core::models::IssuerHandle::generate();
    let own = BrowserCookie::for_issuer(&handle);
    for name in [own.name().to_owned(), own.domain_name()] {
        assert_eq!(BrowserCookie::of_issuer_named(&name), Some(own.clone()));
    }
    for other in [
        "__Host-sid_session",
        "__Host-sid_session-",
        "__Host-sid_session-abc",
        &format!("{}_enrollment", own.name()),
        &format!("sid_session-{handle}"),
        &format!("__Host-sid_account-i-{handle}"),
    ] {
        assert_eq!(BrowserCookie::of_issuer_named(other), None, "{other:?}");
    }
}

/// Widened to a domain, the cookie keeps its value, lifetime and secure
/// attributes, gains `Domain` and takes the `__Secure-` name, since browsers
/// reject a `__Host-` cookie with `Domain` (RFC 6265bis §4.1.3.2). A removal
/// stays a removal; another cookie's value is not rescoped. Bug prevented: a
/// widened scope whose cookie every browser silently drops.
#[test]
fn test_cookie_widens_to_a_domain() {
    let secret = BrowserSecret::generate();
    let set = cookie().set(&secret, 3600);
    let value = set.split(';').next().unwrap().split_once('=').unwrap().1;
    assert_eq!(cookie().domain_name(), "__Secure-sid_session");
    assert_eq!(
        cookie().for_domain(&set, "sid.example.com").unwrap(),
        format!(
            "__Secure-sid_session={value}; Domain=sid.example.com; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"
        )
    );
    assert_eq!(
        cookie()
            .for_domain(&cookie().clear(), "sid.example.com")
            .unwrap(),
        cookie().clear_for_domain("sid.example.com")
    );
    assert_eq!(
        cookie().clear_for_domain("sid.example.com"),
        "__Secure-sid_session=; Domain=sid.example.com; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
    );
    let other = BrowserCookie::new("__Host-sid_other").unwrap();
    assert!(
        cookie()
            .for_domain(&other.set(&secret, 60), "sid.example.com")
            .is_none()
    );
    assert!(cookie().for_domain("garbage", "sid.example.com").is_none());
}

/// Under a widened scope the domain cookie is what the server reads: its
/// value is presented under the cookie's own name and a host-only copy (an
/// older sign-in on this host) gives way to it. Under a narrower scope the
/// domain cookie is dropped and reported, so the response can remove it.
/// Other cookies pass untouched. Bug prevented: two values of one session
/// cookie reaching the reader, which names no session.
#[test]
fn test_domain_variant_on_a_request() {
    let (wide, host) = (BrowserSecret::generate(), BrowserSecret::generate());
    let wide_pair = format!("__Secure-sid_session={}", wide.encode().as_str());
    let host_pair = format!("__Host-sid_session={}", host.encode().as_str());
    let header = format!("theme=dark; {host_pair}; {wide_pair}");

    let (admitted, present) = cookie().with_domain_variant([header.as_str()], true);
    assert!(present);
    let read = cookie()
        .secret(admitted.iter().map(String::as_str))
        .unwrap();
    assert_eq!(read.hash(), wide.hash());
    assert!(admitted.iter().any(|h| h.contains("theme=dark")));

    let (refused, present) = cookie().with_domain_variant([header.as_str()], false);
    assert!(present);
    let read = cookie().secret(refused.iter().map(String::as_str)).unwrap();
    assert_eq!(read.hash(), host.hash());
    assert!(refused.iter().all(|h| !h.contains("__Secure-sid_session")));

    let plain = format!("theme=dark; {host_pair}");
    let (kept, present) = cookie().with_domain_variant([plain.as_str()], true);
    assert!(!present);
    assert_eq!(kept, vec![plain]);
}

/// Every secret is fresh: two sessions never share a hash.
#[test]
fn test_generated_secrets_differ() {
    assert_ne!(
        BrowserSecret::generate().hash(),
        BrowserSecret::generate().hash()
    );
}

/// A past expiry never yields a negative lifetime.
#[test]
fn test_max_age_is_not_negative() {
    assert!(
        cookie()
            .set(&BrowserSecret::generate(), -5)
            .ends_with("Max-Age=0")
    );
}

/// No cookie, another cookie, a malformed or short value, and two values of
/// the cookie name no session.
#[test]
fn test_cookie_headers_without_one_secret_name_nothing() {
    let value = cookie().set(&BrowserSecret::generate(), 60);
    let pair = value.split(';').next().unwrap();
    for headers in [
        vec![],
        vec!["theme=dark"],
        vec!["__Host-sid_session=not*base64"],
        vec!["__Host-sid_session=AAAA"],
        vec!["__Host-sid_session="],
        vec!["sid_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ] {
        assert!(cookie().secret(headers.clone()).is_none(), "{headers:?}");
    }
    let twice = format!("{pair}; {pair}");
    assert!(cookie().secret([twice.as_str()]).is_none());
    assert!(cookie().secret([pair, pair]).is_none());
    assert!(cookie().secret([pair]).is_some());
}

/// Clearing uses the attributes that set the cookie, with no lifetime.
#[test]
fn test_clear_cookie() {
    assert_eq!(
        cookie().clear(),
        "__Host-sid_session=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
    );
}

/// Only the exact serialized origin matches; `null`, a path, another port or
/// scheme do not.
#[test]
fn test_origin_is_exact() {
    let login = url("https://login.sid.example.com/sign-in").origin();
    assert!(origin_is("https://login.sid.example.com", &login));
    for other in [
        "null",
        "",
        "https://login.sid.example.com/",
        "https://login.sid.example.com:8443",
        "http://login.sid.example.com",
        "https://evil.example.com",
    ] {
        assert!(!origin_is(other, &login), "{other}");
    }
    assert!(!origin_is("null", &url("data:text/plain,x").origin()));
}

/// Same site is scheme plus registrable domain; ports and sub-domains may
/// differ, public-suffix neighbours and other schemes may not.
#[test]
fn test_same_site() {
    let same = [
        (
            "https://sid.example.com",
            "https://login.sid.example.com:8443",
        ),
        ("https://a.example.co.uk", "https://b.example.co.uk"),
        ("https://sid.internal", "https://login.sid.internal"),
        ("http://localhost:8085", "http://localhost:9000"),
        ("http://127.0.0.1:1", "http://127.0.0.1:2"),
    ];
    for (a, b) in same {
        assert!(same_site(&url(a), &url(b)), "{a} {b}");
    }
    let different = [
        ("https://sid.example.com", "http://sid.example.com"),
        ("https://a.example.com", "https://a.example.net"),
        ("https://one.github.io", "https://two.github.io"),
        ("https://a.co.uk", "https://b.co.uk"),
        ("http://localhost", "http://127.0.0.1"),
        ("http://127.0.0.1", "http://127.0.0.2"),
    ];
    for (a, b) in different {
        assert!(!same_site(&url(a), &url(b)), "{a} {b}");
    }
}

/// A cookie may be widened to a domain name with a registrable domain of its
/// own; a public suffix, `localhost` and an address are refused, since a
/// browser would drop or misplace such a cookie.
#[test]
fn test_domain_cookie_allowed() {
    for allowed in [
        "https://sid.example.com",
        "https://example.co.uk",
        "https://SID.Example.com",
    ] {
        assert!(
            domain_cookie_allowed(&url(allowed).host().unwrap()),
            "{allowed}"
        );
    }
    for refused in [
        "https://github.io",
        "https://co.uk",
        "http://localhost",
        "http://127.0.0.1",
        "http://[::1]",
    ] {
        assert!(
            !domain_cookie_allowed(&url(refused).host().unwrap()),
            "{refused}"
        );
    }
}

/// The page echoes exactly the token it was given: the encoded token
/// matches, another token, a truncated or extended value, a repeated header,
/// a malformed value and no header do not.
#[test]
fn csrf_matches_only_the_session_token_once() {
    let token = BrowserCsrf::generate();
    let sent = BrowserCsrf::encode(&token);
    assert_eq!(sent.len(), 43);
    assert!(BrowserCsrf::matches([sent.as_str()], &token));

    let other = BrowserCsrf::encode(&BrowserCsrf::generate());
    let truncated = &sent[..42];
    let extended = format!("{sent}A");
    for refused in [
        vec![other.as_str()],
        vec![truncated],
        vec![extended.as_str()],
        vec![sent.as_str(), sent.as_str()],
        vec!["not base64!"],
        vec![""],
        vec![],
    ] {
        assert!(
            !BrowserCsrf::matches(refused.iter().copied(), &token),
            "{refused:?} matched"
        );
    }
}

/// A bound value matches only the session's token and the exact context it
/// was made for: another session's token, another operation or revision, and
/// a truncated value do not. Bug prevented: a CSRF value read for one review
/// approving a later revision or another operation.
#[test]
fn bound_csrf_matches_only_its_session_and_context() {
    let token = BrowserCsrf::generate();
    let value = BrowserCsrf::bound(&token, b"op-1:0");
    assert_eq!(value, BrowserCsrf::bound(&token, b"op-1:0"));
    assert!(BrowserCsrf::bound_matches(&value, &token, b"op-1:0"));

    let other = BrowserCsrf::generate();
    assert!(!BrowserCsrf::bound_matches(&value, &other, b"op-1:0"));
    assert!(!BrowserCsrf::bound_matches(&value, &token, b"op-1:1"));
    assert!(!BrowserCsrf::bound_matches(&value, &token, b"op-2:0"));
    assert!(!BrowserCsrf::bound_matches(&value[..31], &token, b"op-1:0"));
    assert!(!BrowserCsrf::bound_matches(&[], &token, b"op-1:0"));
}
