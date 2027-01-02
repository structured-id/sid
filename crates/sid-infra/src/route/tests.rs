// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

/// The root routes of the base issuer, read from the proto rules, are its
/// protocol endpoints only: the browser API mount, the cabinet, Central's
/// hosted entry and the scoped forms are not, so an edge never sends them to
/// the base issuer.
#[test]
fn the_root_issuer_endpoints_are_its_protocol_routes() {
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/jwks",
        "/userinfo",
        "/oauth2/authorize",
        "/oauth2/end-session",
        "/oauth2/token",
        "/oauth2/introspect",
        "/oauth2/revoke",
        "/oauth2/device",
        "/oauth2/register",
        "/oauth2/register/client-1",
        "/auth/federation/start",
        "/auth/federation/callback",
        "/auth/federation/connections",
    ] {
        assert_eq!(root_issuer_endpoint(path), Some(path), "{path}");
    }
    for path in [
        "/",
        "/dashboard/",
        "/api/sid.v1.authn.AuthService/OpaqueLoginStart",
        "/auth/entry",
        "/oauth2",
        "/oauth2/unknown",
        "/oauth2/register/",
        "/oauth2/register/client-1/x",
        "/jwksx",
        "/.well-known/oauth-authorization-server/i/0123456789abcdef0123456789abcdef",
        "/i/0123456789abcdef0123456789abcdef/jwks",
    ] {
        assert_eq!(root_issuer_endpoint(path), None, "{path}");
    }
}

/// The gRPC path is split off `/api/...`.
#[test]
fn api_method_names_the_grpc_path() {
    assert_eq!(
        api_method("/api/sid.v1.authn.AuthService/OpaqueLoginStart"),
        Some("/sid.v1.authn.AuthService/OpaqueLoginStart")
    );
}

/// Anything else is outside the mount: the bare mount, a longer segment that
/// only starts with it, the transport-named mount it replaced, a root gRPC
/// path, an issuer-addressed path.
#[test]
fn other_paths_are_outside_the_api_mount() {
    for path in [
        "/api",
        "/apix/sid.v1.authn.AuthService/OpaqueLoginStart",
        "/grpc/sid.v1.authn.AuthService/OpaqueLoginStart",
        "/sid.v1.authn.AuthService/OpaqueLoginStart",
        "/i/0123abcd/api/sid.v1.authn.AuthService/OpaqueLoginStart",
    ] {
        assert_eq!(api_method(path), None, "{path}");
    }
}

/// Each endpoint's cookie capability is the one its session contract names:
/// authorization reads the session, end-session reads and clears it, the
/// ceremonies that complete a sign-in issue it and each second factor that
/// completes a pending sign-in reads that context and issues the session.
/// Protocol endpoints, ceremony steps that complete nothing, near-miss paths
/// and unpublished methods get none.
#[test]
fn each_endpoint_gets_its_own_cookie_capability() {
    let session = |endpoint: &str| issuer_cookies(endpoint).session;
    assert_eq!(session("/oauth2/authorize"), Some(SessionCookieUse::Read));
    assert_eq!(
        session("/oauth2/end-session"),
        Some(SessionCookieUse::ReadAndClear)
    );
    for method in PENDING_COMPLETING_METHODS {
        assert_eq!(
            session(&format!("/api{method}")),
            Some(SessionCookieUse::ReadAndIssue),
            "{method}"
        );
    }
    for method in ISSUING_METHODS {
        assert_eq!(
            session(&format!("/api{method}")),
            Some(SessionCookieUse::Issue),
            "{method}"
        );
    }
    for endpoint in [
        "/oauth2/token",
        "/oauth2/userinfo",
        "/oauth2/introspect",
        "/oauth2/revoke",
        "/jwks",
        "/.well-known/openid-configuration",
        "/oauth2/authorize/x",
        "/api/sid.v1.authn.AuthService/OpaqueLoginStart",
        "/api/sid.v1.authn.AuthService/OAuth2Authorize",
        "/api/sid.v1.IdentityService/GetCurrentProfile",
        "/apix/sid.v1.authn.AuthService/OpaqueLoginFinish",
        "/auth/federation/connections",
        "/auth/federation/callback/x",
        "/auth/federation/0123456789abcdef0123456789abcdef/callback",
    ] {
        assert_eq!(
            issuer_cookies(endpoint),
            IssuerCookies::default(),
            "{endpoint}"
        );
    }
}

/// A recovery code completes a pending browser sign-in as TOTP does: on the
/// issuer path it receives the pending context's cookie and its answer may
/// set the session.
/// Bug prevented: an edge in front of several issuers stripping the pending
/// context from `VerifyRecoveryCode` and dropping the session it delivers, so
/// a holder without the authenticator cannot finish signing in in a browser.
#[test]
fn a_recovery_code_completes_the_pending_sign_in() {
    let cookies = issuer_cookies("/api/sid.v1.authn.AuthService/VerifyRecoveryCode");
    assert_eq!(cookies.session, Some(SessionCookieUse::ReadAndIssue));
    assert!(cookies.receives_session() && cookies.sets_session());
}

/// The passkey registration a sign-in owes reads the pending sign-in's
/// cookie at both phases, and its Finish, declared able to complete the
/// sign-in, may set the completed session's cookie; its Start sets none.
/// Bug prevented: the edge in front of several issuers stripping the session
/// cookie the registration's Finish sets, so a sign-in completed by its
/// passkey registration delivered no session to the browser.
#[test]
fn a_passkey_registration_may_complete_the_pending_sign_in() {
    let finish = issuer_cookies("/api/sid.v1.authn.AuthService/WebAuthnRegistrationFinish");
    assert_eq!(finish.session, Some(SessionCookieUse::ReadAndIssue));
    assert!(finish.receives_session() && finish.sets_session());
    let start = issuer_cookies("/api/sid.v1.authn.AuthService/WebAuthnRegistrationStart");
    assert_eq!(start.session, Some(SessionCookieUse::Read));
    assert!(start.receives_session() && !start.sets_session());
}

/// A sign-in page enrolls the first factor a pending sign-in is offered from
/// that context's cookie: both steps receive the session cookie, and neither
/// sets it, since the enrolled factor completes the sign-in afterwards.
/// Bug prevented: an edge in front of several issuers stripping the pending
/// context from the enrollment, so a sign-in owing a factor it has not got
/// can never enroll one in a browser and never completes.
#[test]
fn a_first_factor_enrollment_reads_the_pending_sign_in() {
    for method in [
        "/sid.v1.authn.AuthService/StartTotpEnrollment",
        "/sid.v1.authn.AuthService/FinishTotpEnrollment",
    ] {
        let cookies = issuer_cookies(&format!("/api{method}"));
        assert_eq!(cookies.session, Some(SessionCookieUse::Read), "{method}");
        assert!(cookies.receives_session() && !cookies.sets_session());
    }
}

/// The administration console acts in the browser's own session against its
/// installation's API: every method whose declared access rule admits the
/// caller's own session reads the session cookie and sets none, read from
/// the methods' own declarations; a method that admits no own session gets
/// no cookie.
/// Bug prevented: an edge in front of several issuers stripping the session
/// from a hosted console's calls, so `GetBrowserSession` and every
/// administrative call through the edge were refused as unauthenticated.
#[cfg(feature = "issuer-routes")]
#[test]
fn a_method_admitting_the_own_session_reads_it() {
    for method in [
        "/sid.v1.authn.AuthService/GetBrowserSession",
        "/sid.v1.projects.ProjectService/CreateApplication",
    ] {
        let cookies = issuer_cookies(&format!("/api{method}"));
        assert_eq!(cookies.session, Some(SessionCookieUse::Read), "{method}");
        assert!(cookies.receives_session() && !cookies.sets_session());
    }
    // Admits no own session: open, before anyone signs in.
    assert_eq!(
        issuer_cookies("/api/sid.v1.authn.AuthService/OpaqueLoginStart"),
        IssuerCookies::default()
    );
}

/// An edge in front of an installation reads its session for exactly the
/// own-session methods of the services enabled on that installation's
/// browser surface: a host's enabled console API receives it, a service not
/// enabled there (whatever its access rule) receives nothing. Here SID's own
/// descriptor set stands for a host's.
/// Bug prevented: an edge stripping the session from a hosted edition's
/// console API, or forwarding it to every service of a described schema.
#[cfg(feature = "issuer-routes")]
#[test]
fn an_enabled_host_service_reads_the_session_on_its_surface() {
    let surface = BrowserSurface::default()
        .with_services(
            sid_proto::FILE_DESCRIPTOR_SET,
            &["sid.v1.admin.RealmService"],
        )
        .unwrap();
    let enabled = "/api/sid.v1.admin.RealmService/GetLoginSettings";
    assert_eq!(
        surface.issuer_cookies(enabled).session,
        Some(SessionCookieUse::Read)
    );
    let other = "/api/sid.v1.projects.ProjectService/CreateApplication";
    assert_eq!(surface.issuer_cookies(other).session, None);
    assert_eq!(
        BrowserSurface::default().issuer_cookies(enabled).session,
        None
    );
}

/// A host enables a service for its pages, which call it over gRPC-Web: every
/// method of it admitting the caller's own session is on the surface, one
/// declaring no HTTP binding included, and a method that admits no session is
/// not. SID's built-in surface, named by nobody, keeps to the bound methods:
/// the RPC form of authorization is no browser endpoint there.
/// Bug prevented: a hosted edition's console refused its organization's own
/// commands, declared for gRPC only, with "no such method under an issuer
/// path", and an edge stripping the session from them.
#[cfg(feature = "issuer-routes")]
#[test]
fn an_enabled_host_service_needs_no_http_binding() {
    let surface = BrowserSurface::default()
        .with_services(
            sid_proto::FILE_DESCRIPTOR_SET,
            &["sid.v1.authn.AuthService"],
        )
        .unwrap();
    let unbound = "/sid.v1.authn.AuthService/OAuth2Authorize";
    assert!(surface.admits_own_session(unbound));
    assert_eq!(
        surface.issuer_cookies(&format!("/api{unbound}")).session,
        Some(SessionCookieUse::Read)
    );
    assert!(!surface.admits_own_session("/sid.v1.authn.AuthService/OAuth2Token"));
    assert!(!BrowserSurface::builtin().admits_own_session(unbound));
}

/// A host's page registered on the surface as reading the session receives
/// the issuer's session cookie and may set none; the same path on a surface
/// without that registration, SID's built-in one included, receives nothing.
/// Bug prevented: an edge stripping the session from a host page the
/// federated entry returns the signed-in browser to, so the page found no
/// session and sent the browser to sign in again, in a loop.
#[test]
fn a_registered_host_page_reads_the_session_on_its_surface() {
    let page = "/host-page";
    let surface = BrowserSurface::default().with_session_page(page);
    let cookies = surface.issuer_cookies(page);
    assert_eq!(cookies.session, Some(SessionCookieUse::Read));
    assert!(cookies.receives_session());
    assert!(!cookies.sets_session());
    assert_eq!(cookies.entry, None);
    assert!(!cookies.account);
    assert_eq!(surface.issuer_cookies("/host-page/other").session, None);
    assert_eq!(surface.issuer_cookies("/other-page").session, None);
    assert_eq!(BrowserSurface::builtin().issuer_cookies(page).session, None);
}

/// A console signing out of the installation's own session reads it and
/// clears its cookie in the answer.
/// Bug prevented: an edge reading the sign-out as a read only, stripping the
/// clearing `Set-Cookie`, so the revoked session's cookie stayed in the
/// browser.
#[test]
fn the_browser_sign_out_reads_and_clears_the_session() {
    let cookies = issuer_cookies("/api/sid.v1.authn.AuthService/EndBrowserSession");
    assert_eq!(cookies.session, Some(SessionCookieUse::ReadAndClear));
    assert!(cookies.receives_session() && cookies.sets_session());
}

/// The sign-in page steps its live session up by its cookie: the context
/// read that offers the step-up and the challenge request read the session,
/// and the completion reads it and sets the rotated cookie.
/// Bug prevented: an edge in front of several issuers stripping the cookie
/// from the step-up, so a browser below a client's requirement must sign in
/// again with its password, or dropping the rotated cookie so the elevated
/// session cannot be used.
#[test]
fn a_browser_step_up_reads_and_rotates_the_session() {
    let session = |method: &str| issuer_cookies(&format!("/api{method}")).session;
    assert_eq!(
        session("/sid.v1.authn.AuthService/GetSignInContext"),
        Some(SessionCookieUse::Read)
    );
    assert_eq!(
        session("/sid.v1.authn.AuthService/RequestStepUp"),
        Some(SessionCookieUse::Read)
    );
    assert_eq!(
        session("/sid.v1.authn.AuthService/CompleteStepUp"),
        Some(SessionCookieUse::ReadAndIssue)
    );
}

/// The consent interaction acts for the browser's session on the operation
/// the authorization endpoint raised for it: each of its methods reads the
/// session cookie and sets none.
/// Bug prevented: an edge in front of several issuers dropping the session
/// cookie on the way to the consent review, so the installation sees no
/// session, answers that there is no operation to read, and a sign-in that
/// needs consent never completes.
#[test]
fn the_consent_interaction_reads_the_session() {
    for method in CONSENT_METHODS {
        let cookies = issuer_cookies(&format!("/api{method}"));
        assert_eq!(
            cookies,
            IssuerCookies {
                session: Some(SessionCookieUse::Read),
                ..IssuerCookies::default()
            },
            "{method}"
        );
        assert!(cookies.receives_session() && !cookies.sets_session());
    }
}

/// Every method of the consent interaction service is one of those: a method
/// added to it gets a cookie decision here, not silence at the edge.
#[cfg(feature = "issuer-routes")]
#[test]
fn every_consent_interaction_method_is_listed() {
    let pool = prost_reflect::DescriptorPool::decode(sid_proto::FILE_DESCRIPTOR_SET).unwrap();
    let service = pool
        .get_service_by_name("sid.v1.authn.AuthFlowService")
        .expect("the consent interaction service is in the descriptor set");
    let mut published: Vec<String> = service
        .methods()
        .map(|method| format!("/{}/{}", service.full_name(), method.name()))
        .collect();
    published.sort();
    let mut listed: Vec<String> = CONSENT_METHODS.iter().map(|m| (*m).to_owned()).collect();
    listed.sort();
    assert_eq!(listed, published);
}

/// A federated entry's start sets the correlation cookie of the entry it
/// starts and reads nothing; its return reads that cookie and sets the
/// session it admits. Bug prevented: an edge that drops the correlation
/// cookie on the way to the callback, so no entry ever completes, or one
/// that hands the session cookie to the start.
#[test]
fn a_federated_entry_gets_its_correlation_cookie() {
    assert_eq!(
        issuer_cookies("/auth/federation/start"),
        IssuerCookies {
            entry: Some(EntryCookieUse::Start),
            ..IssuerCookies::default()
        }
    );
    assert_eq!(
        issuer_cookies("/auth/federation/callback"),
        IssuerCookies {
            session: Some(SessionCookieUse::Issue),
            entry: Some(EntryCookieUse::Return),
            ..IssuerCookies::default()
        }
    );
}

/// An email registration's verify sets its context cookie and its first
/// factor's steps, a passkey's and a password's, receive it; nothing else
/// exchanges it, and no registration step touches the session. Bug prevented: an edge that drops the context
/// cookie either way, so a registration through a shared host never gets
/// past its address.
#[test]
fn a_registration_gets_its_context_cookie() {
    assert_eq!(
        issuer_cookies(&format!("/api{REGISTRATION_OPENING_METHOD}")),
        IssuerCookies {
            registration: Some(RegistrationCookieUse::Open),
            ..IssuerCookies::default()
        }
    );
    for method in REGISTRATION_CONTEXT_METHODS {
        // The password steps also continue an assigned account's enrollment.
        let enrollment = ENROLLMENT_CONTEXT_METHODS
            .contains(method)
            .then_some(EnrollmentCookieUse::Present);
        assert_eq!(
            issuer_cookies(&format!("/api{method}")),
            IssuerCookies {
                registration: Some(RegistrationCookieUse::Present),
                enrollment,
                ..IssuerCookies::default()
            },
            "{method}"
        );
    }
    for endpoint in [
        "/api/sid.v1.authn.AuthService/StartEmailRegistration",
        "/api/sid.v1.authn.AuthService/ResendEmailRegistration",
        "/api/sid.v1.authn.AuthService/OpaqueLoginFinish",
    ] {
        assert_eq!(issuer_cookies(endpoint).registration, None, "{endpoint}");
    }
    let open = IssuerCookies {
        registration: Some(RegistrationCookieUse::Open),
        ..IssuerCookies::default()
    };
    assert!(open.sets_registration() && !open.receives_registration());
    let present = IssuerCookies {
        registration: Some(RegistrationCookieUse::Present),
        ..IssuerCookies::default()
    };
    assert!(present.receives_registration() && !present.sets_registration());
    assert_eq!(
        registration_cookie("__Host-sid_session-ab12"),
        "__Host-sid_session-ab12_registration"
    );
}

/// The password registration steps read the enrollment context cookie an
/// assigned account's first factor continues with; the creation of the
/// installation's Work opens it on the issuer's own route, reading the
/// administrator's session; nothing else reads or sets it. Bug prevented:
/// the context the Work's creation opened never reaching the browser, or the
/// registration steps, through an edge that forwards only what the route
/// contract names.
#[test]
fn only_the_password_registration_reads_the_enrollment_context() {
    for method in ENROLLMENT_CONTEXT_METHODS {
        let cookies = issuer_cookies(&format!("/api{method}"));
        assert!(cookies.receives_enrollment(), "{method}");
        assert!(!cookies.sets_enrollment(), "{method}");
        assert_eq!(cookies.session, None, "{method}");
    }
    let opening = issuer_cookies(&format!("/api{ENROLLMENT_OPENING_METHOD}"));
    assert!(opening.sets_enrollment());
    assert!(!opening.receives_enrollment());
    assert_eq!(opening.session, Some(SessionCookieUse::Read));
    for endpoint in [
        "/api/sid.v1.authn.AuthService/PasskeyRegistrationStart",
        "/api/sid.v1.authn.AuthService/VerifyEmailRegistration",
        "/api/sid.v1.authn.AuthService/OpaqueLoginFinish",
        "/api/sid.v1.admin.AdminService/ClaimInstance",
        "/oauth2/authorize",
    ] {
        assert_eq!(issuer_cookies(endpoint).enrollment, None, "{endpoint}");
    }
    assert_eq!(
        enrollment_cookie("__Host-sid_session-ab12"),
        "__Host-sid_session-ab12_enrollment"
    );
}

/// The capability's directions: what reads the session receives it, what
/// issues or clears it may set it, and only a returning entry receives its
/// correlation cookie while both entry endpoints may set one.
#[test]
fn capabilities_name_their_directions() {
    let with = |session| IssuerCookies {
        session: Some(session),
        ..IssuerCookies::default()
    };
    assert!(with(SessionCookieUse::Read).receives_session());
    assert!(!with(SessionCookieUse::Read).sets_session());
    assert!(!with(SessionCookieUse::Issue).receives_session());
    assert!(with(SessionCookieUse::Issue).sets_session());
    assert!(with(SessionCookieUse::ReadAndIssue).receives_session());
    assert!(with(SessionCookieUse::ReadAndIssue).sets_session());
    assert!(with(SessionCookieUse::ReadAndClear).receives_session());
    assert!(with(SessionCookieUse::ReadAndClear).sets_session());
    let entry = |entry| IssuerCookies {
        entry: Some(entry),
        ..IssuerCookies::default()
    };
    assert!(!entry(EntryCookieUse::Start).receives_entry());
    assert!(entry(EntryCookieUse::Start).sets_entry());
    assert!(entry(EntryCookieUse::Return).receives_entry());
    assert!(entry(EntryCookieUse::Return).sets_entry());
    let none = IssuerCookies::default();
    assert!(!none.receives_session() && !none.sets_session());
    assert!(!none.receives_entry() && !none.sets_entry());
}

/// An issuer's account application, served under its issuer path, exchanges
/// its own session and sign-in correlation cookies on every endpoint of its
/// mount, and no issuer cookie; the issuer's other endpoints exchange none of
/// its cookies.
/// Bug prevented: an edge in front of a hosted site stripping the account
/// application's correlation cookie from its sign-in start, so every
/// callback failed as a sign-in started in another browser.
#[test]
fn the_account_application_exchanges_its_own_cookies() {
    for endpoint in [
        "/account",
        "/account/",
        "/account/auth/login",
        "/account/auth/callback",
        "/account/sid.v1.profile.AccountService/GetProfile",
    ] {
        let cookies = issuer_cookies(endpoint);
        assert!(
            cookies.receives_account() && cookies.sets_account(),
            "{endpoint}"
        );
        assert!(!cookies.receives_session() && !cookies.sets_session());
        assert!(!cookies.receives_entry() && !cookies.sets_entry());
    }
    for endpoint in [
        "/oauth2/authorize",
        "/api/sid.v1.authn.AuthService/OpaqueLoginFinish",
        "/accounts",
    ] {
        let cookies = issuer_cookies(endpoint);
        assert!(
            !cookies.receives_account() && !cookies.sets_account(),
            "{endpoint}"
        );
    }
}

/// The account application's cookies of one issuer are its session cookie
/// and the correlation cookies named under it; a sibling issuer's are not.
#[test]
fn the_account_cookies_are_named_for_their_issuer() {
    let account = account_cookie("0123456789abcdef0123456789abcdef");
    assert_eq!(
        account,
        "__Host-sid_account-i-0123456789abcdef0123456789abcdef"
    );
    assert!(is_account_cookie(&account, &account));
    assert!(is_account_cookie(
        &account,
        &format!("{account}-signin-0011223344556677")
    ));
    let sibling = account_cookie("fedcba9876543210fedcba9876543210");
    assert!(!is_account_cookie(&account, &sibling));
    assert!(!is_account_cookie(
        &account,
        &format!("{sibling}-signin-0011223344556677")
    ));
    assert!(!is_account_cookie(
        &account,
        "__Host-sid_session-0123456789abcdef0123456789abcdef"
    ));
}

/// The correlation cookie a relying party names for a sign-in is one of its
/// account application's cookies.
/// Bug prevented: the relying party renaming its correlation cookie while the
/// edge still recognizes the old form, so sign-ins break again behind it.
#[cfg(feature = "authn-grpc")]
#[test]
fn a_relying_party_correlation_cookie_is_an_account_cookie() {
    let account = account_cookie("0123456789abcdef0123456789abcdef");
    let correlation = sid_authn::relying_party::sign_in_cookie(&account, "any state");
    assert!(is_account_cookie(&account, &correlation));
}
