// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

/// The handle and the gRPC path are split off `/i/{handle}/api/...`.
#[test]
fn addressed_path_names_handle_and_method() {
    assert_eq!(
        addressed("/i/0123abcd/api/sid.v1.authn.AuthService/OpaqueLoginStart"),
        Some(("0123abcd", "/sid.v1.authn.AuthService/OpaqueLoginStart"))
    );
}

/// A method the route contract lets set the session is published on the
/// sign-in surface: the contract never names a method the issuer path does
/// not serve.
#[test]
fn every_issuing_method_is_published() {
    use sid_infra::route::{ISSUING_METHODS, PENDING_COMPLETING_METHODS};
    for method in ISSUING_METHODS.iter().chain(PENDING_COMPLETING_METHODS) {
        assert!(BROWSER_METHODS.contains(method), "{method}");
    }
}

/// A sign-in may be offered a first factor to enroll: the ceremony is on the
/// surface that offers it.
#[test]
fn a_first_factor_enrollment_is_published() {
    for method in [
        "/sid.v1.authn.AuthService/StartTotpEnrollment",
        "/sid.v1.authn.AuthService/FinishTotpEnrollment",
    ] {
        assert!(BROWSER_METHODS.contains(&method), "{method}");
    }
}

/// A sign-in page registers a passwordless account before it holds a
/// session: every step of that registration is on the sign-in surface, or an
/// issuer-addressed page is refused at its first step.
#[test]
fn a_passwordless_registration_is_published() {
    for method in [
        "/sid.v1.authn.AuthService/StartEmailRegistration",
        "/sid.v1.authn.AuthService/ResendEmailRegistration",
        "/sid.v1.authn.AuthService/VerifyEmailRegistration",
        "/sid.v1.authn.AuthService/PasskeyRegistrationStart",
        "/sid.v1.authn.AuthService/PasskeyRegistrationFinish",
    ] {
        assert!(BROWSER_METHODS.contains(&method), "{method}");
    }
}

/// The consent review of an operation is called under the issuer the
/// authorization is for: every step of it is on that issuer's surface, or a
/// user of an issuer-addressed page cannot complete the authorization.
#[test]
fn the_consent_review_is_published() {
    for method in [
        "/sid.v1.authn.AuthFlowService/GetConsent",
        "/sid.v1.authn.AuthFlowService/SubmitConsent",
        "/sid.v1.authn.AuthFlowService/GetFlowState",
    ] {
        assert!(BROWSER_METHODS.contains(&method), "{method}");
    }
}

/// A sign-in page on a shared origin renders the choices of the issuer its
/// request is addressed to: that issuer's public settings are on its
/// surface, or the page can only show another authority's.
#[test]
fn the_public_settings_are_published() {
    let method = "/sid.v1.ui.PublicUiSettingsService/GetPublicUiSettings";
    assert!(BROWSER_METHODS.contains(&method), "{method}");
}

/// An installation reached only through its issuer path (a hosted site on a
/// shared host) has its pages call every published method that admits their
/// own session there: the console's session check and its administration.
/// The edge forwards the session to exactly these methods.
/// Bug prevented: a hosted console refused every call but sign-in with "no
/// such method under an issuer path".
#[test]
fn the_own_session_methods_are_published() {
    for method in [
        "/sid.v1.authn.AuthService/GetBrowserSession",
        "/sid.v1.projects.ProjectService/CreateApplication",
        "/sid.v1.authz.AuthzService/ListRoles",
    ] {
        assert!(published(method, BrowserSurface::builtin()), "{method}");
    }
    // The sign-in surface stays published; a method the schema lacks is not.
    let builtin = BrowserSurface::builtin();
    assert!(published(
        "/sid.v1.authn.AuthService/OpaqueLoginStart",
        builtin
    ));
    assert!(!published(
        "/sid.v1.authn.AuthService/NoSuchMethod",
        builtin
    ));
    // A host's own service served beside SID's, whatever its access rule, is
    // not reached through an issuer path unless the host enabled it there.
    assert!(!published(
        "/example.v1.HostAdminService/SetSetting",
        builtin
    ));
}

/// An installation reached only through its issuer path serves its own
/// services' calls there: every method of the public API that admits a
/// client's own token, one no page may call included, and it receives none of
/// the issuer's cookies. A method that admits no such token and no session is
/// not published by this.
/// Bug prevented: a hosted site's application server refused its own command
/// (inviting a visitor to register) with "no such method under an issuer
/// path", while a site at a root address served it.
#[test]
fn the_service_methods_are_published() {
    let invite = "/sid.v1.admin.EnrollmentService/InviteToRegister";
    assert!(published(invite, BrowserSurface::builtin()));
    assert_eq!(
        sid_infra::route::issuer_cookies(&format!("/api{invite}")),
        sid_infra::route::IssuerCookies::default()
    );
    // The account application's own calls go through its mount.
    assert!(!published(
        "/sid.v1.attestation.AttestationService/RevokeDeviceKey",
        BrowserSurface::builtin()
    ));
}

/// A host publishes on the issuer path exactly the services it enables on
/// the installation's browser surface: their own-session methods, and none
/// of their neighbours' in the same descriptor set, whose access rules it
/// may still describe. Here SID's own descriptor set stands for a host's.
/// Bug prevented: a hosted edition's console API (its own-session methods)
/// unreachable from its console, or every service of a described schema
/// published at once.
#[test]
fn a_host_publishes_only_the_services_it_enables() {
    let surface = BrowserSurface::default()
        .with_services(
            sid_proto::FILE_DESCRIPTOR_SET,
            &["sid.v1.admin.RealmService"],
        )
        .unwrap();
    assert!(published(
        "/sid.v1.admin.RealmService/GetLoginSettings",
        &surface
    ));
    assert!(!published(
        "/sid.v1.projects.ProjectService/CreateApplication",
        &surface
    ));
    assert!(!published(
        "/example.v1.HostAdminService/SetSetting",
        &surface
    ));
    // The sign-in surface stays published on any surface.
    assert!(published(
        "/sid.v1.authn.AuthService/OpaqueLoginStart",
        &surface
    ));
    // A service its descriptor set lacks is refused, not silently left off.
    assert!(
        BrowserSurface::default()
            .with_services(
                sid_proto::FILE_DESCRIPTOR_SET,
                &["example.v1.HostAdminService"]
            )
            .is_err()
    );
}

/// A page sends a keyed command only after it obtains the operation period
/// from the store that owns the operation, which for an issuer-addressed page
/// is the addressed installation: wherever a keyed command is published, the
/// period is too.
/// Bug prevented: a hosted console's keyed commands (its local administrator
/// account among them) never left the page, refused at the period with "no
/// such method under an issuer path".
#[test]
fn the_operation_period_is_published_with_keyed_commands() {
    assert!(published(
        "/sid.v1.admin.AdminService/CreateInstallationWork",
        BrowserSurface::builtin()
    ));
    assert!(published(
        "/sid.v1.common.OperationService/GetOperationPeriod",
        BrowserSurface::builtin()
    ));
}

/// Anything else is no addressed call: no handle, no `api` segment, a longer
/// segment that only starts with it, the transport-named mount the API path
/// replaced, another issuer endpoint, a root gRPC path.
#[test]
fn other_paths_are_not_addressed() {
    for path in [
        "/i/",
        "/i/0123abcd",
        "/i/0123abcd/api",
        "/i/0123abcd/apix/sid.v1.authn.AuthService/OpaqueLoginStart",
        "/i/0123abcd/grpc/sid.v1.authn.AuthService/OpaqueLoginStart",
        "/i/0123abcd/oauth2/token",
        "/sid.v1.authn.AuthService/OpaqueLoginStart",
    ] {
        assert_eq!(addressed(path), None, "{path}");
    }
}

/// Every published path is a gRPC path (`/package.Service/Method`), listed
/// once.
#[test]
fn browser_methods_are_distinct_grpc_paths() {
    let mut seen = std::collections::HashSet::new();
    for method in BROWSER_METHODS {
        let (service, name) = method
            .strip_prefix('/')
            .and_then(|m| m.split_once('/'))
            .unwrap_or_else(|| panic!("{method}"));
        assert!(
            service.contains('.') && !name.is_empty() && !name.contains('/'),
            "{method}"
        );
        assert!(seen.insert(method), "{method} listed twice");
    }
}
