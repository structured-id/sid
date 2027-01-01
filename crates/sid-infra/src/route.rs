// SPDX-License-Identifier: AGPL-3.0-only
//! The browser-facing route contract of an issuer's HTTP surface: where the
//! browser's RPCs are mounted and which cookies of its issuer each endpoint
//! receives and sets. The serving issuer and every edge in front of it read
//! this one declaration; an edge keeps no list of its own.

/// The public mount of a browser's RPCs on a single-authority surface:
/// `/api/{package.Service}/{Method}`, the gRPC path under it unchanged.
pub const API_MOUNT: &str = "/api";

/// The gRPC path of a call under [`API_MOUNT`]; `None` for any other path.
pub fn api_method(path: &str) -> Option<&str> {
    let method = path.strip_prefix(API_MOUNT)?;
    method.starts_with('/').then_some(method)
}

/// The gRPC paths another installation calls an issuer at, below the issuer's
/// own path (`/i/{handle}/api/...`): what a relying party and a recipient of
/// its identities ask it. Each request names the issuer too, and must name
/// the one its path does.
pub const PEER_METHODS: &[&str] = &[
    "/sid.v1.authn.OidcProviderService/GetProviderMetadata",
    "/sid.v1.authn.OidcProviderService/GetJwks",
    "/sid.v1.authn.AuthService/OAuth2Token",
    "/sid.v1.federation.ClaimFreshnessService/CheckClaimFreshness",
    "/sid.v1.federation.InvitationNoticeService/NotifyInvitation",
    "/sid.v1.federation.PlatformCaService/GetPlatformCas",
    "/sid.v1.federation.PlatformCaService/GetPlatformCaCrl",
];

/// What an issuer endpoint does with its issuer's browser-session cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCookieUse {
    /// Reads the session; sets nothing.
    Read,
    /// Sets the session a completed sign-in creates; reads none.
    Issue,
    /// Reads the sign-in's pending context and sets the session it completes.
    ReadAndIssue,
    /// Reads the session and clears it when single sign-on ends.
    ReadAndClear,
}

/// What a federated entry endpoint does with its correlation cookies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryCookieUse {
    /// Sets the correlation cookie of the entry it starts.
    Start,
    /// Reads the returning entry's correlation cookie and clears it; may set
    /// the cookie of a new entry it restarts.
    Return,
}

/// What a passwordless registration endpoint does with the context cookie
/// of the registration it continues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationCookieUse {
    /// Sets the context a confirmed address opens; reads none.
    Open,
    /// Reads the context it continues; sets nothing.
    Present,
}

/// The cookies of its own issuer an endpoint below `/i/{handle}` receives
/// and sets; an edge in front of the issuer forwards nothing else either way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IssuerCookies {
    pub session: Option<SessionCookieUse>,
    pub entry: Option<EntryCookieUse>,
    pub registration: Option<RegistrationCookieUse>,
    /// What the endpoint does with the enrollment context cookie of an
    /// assigned account's first factor.
    pub enrollment: Option<EnrollmentCookieUse>,
    /// Whether the endpoint belongs to the issuer's account application
    /// (below [`ACCOUNT_MOUNT`]), which receives and sets its own session
    /// and sign-in correlation cookies ([`is_account_cookie`]).
    pub account: bool,
}

/// The mount of an issuer's account application below `/i/{handle}`: a
/// hosted site serves its cabinet there.
pub const ACCOUNT_MOUNT: &str = "/account/";

/// The session cookie of the account application served below the issuer
/// `handle`: every site on the shared host has its own.
pub fn account_cookie(handle: &str) -> String {
    format!("__Host-sid_account-i-{handle}")
}

/// Whether `name` is one of the account application's cookies whose session
/// cookie is `account`: that cookie, or the correlation cookie of one of its
/// sign-ins, named under it as `{account}-signin-{digest}`.
pub fn is_account_cookie(account: &str, name: &str) -> bool {
    name.strip_prefix(account)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("-signin-"))
}

/// What an endpoint does with the enrollment context cookie of an assigned
/// account's first factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentCookieUse {
    /// Sets the context the installation's Work creation opens; reads none.
    Open,
    /// Reads the context the first password continues with; sets nothing.
    Present,
}

/// The cookie a browser holds its issuer's first-factor enrollment context
/// in, named after that issuer's session cookie `session`.
pub fn enrollment_cookie(session: &str) -> String {
    format!("{session}_enrollment")
}

/// The registration steps that present the enrollment context cookie: the
/// assigned account's first password continues through them.
pub const ENROLLMENT_CONTEXT_METHODS: &[&str] = &[
    "/sid.v1.authn.AuthService/OpaqueZkppRegistrationStart",
    "/sid.v1.authn.AuthService/OpaqueZkppRegistrationFinish",
];

/// The administration step whose answer opens the enrollment context: the
/// creation of the installation's Work, for the holder who creates it.
pub const ENROLLMENT_OPENING_METHOD: &str = "/sid.v1.admin.AdminService/CreateInstallationWork";

/// The cookie a browser holds the context of a registration with a confirmed
/// address at its issuer in, named after that issuer's session cookie `session`.
pub fn registration_cookie(session: &str) -> String {
    format!("{session}_registration")
}

/// The registration step whose answer opens the context cookie.
pub const REGISTRATION_OPENING_METHOD: &str = "/sid.v1.authn.AuthService/VerifyEmailRegistration";

/// The registration steps that present the context cookie: its first factor,
/// a passkey or a password.
pub const REGISTRATION_CONTEXT_METHODS: &[&str] = &[
    "/sid.v1.authn.AuthService/PasskeyRegistrationStart",
    "/sid.v1.authn.AuthService/PasskeyRegistrationFinish",
    "/sid.v1.authn.AuthService/OpaqueZkppRegistrationStart",
    "/sid.v1.authn.AuthService/OpaqueZkppRegistrationFinish",
];

impl IssuerCookies {
    /// Whether the endpoint is sent the registration context cookie.
    pub fn receives_registration(&self) -> bool {
        self.registration == Some(RegistrationCookieUse::Present)
    }

    /// Whether the endpoint's answer may set the registration context cookie.
    pub fn sets_registration(&self) -> bool {
        self.registration == Some(RegistrationCookieUse::Open)
    }

    /// Whether the endpoint is sent the enrollment context cookie.
    pub fn receives_enrollment(&self) -> bool {
        self.enrollment == Some(EnrollmentCookieUse::Present)
    }

    /// Whether the endpoint's answer may set the enrollment context cookie.
    pub fn sets_enrollment(&self) -> bool {
        self.enrollment == Some(EnrollmentCookieUse::Open)
    }

    /// Whether the endpoint is sent the issuer's session cookie.
    pub fn receives_session(&self) -> bool {
        matches!(
            self.session,
            Some(
                SessionCookieUse::Read
                    | SessionCookieUse::ReadAndIssue
                    | SessionCookieUse::ReadAndClear
            )
        )
    }

    /// Whether the endpoint's answer may set or clear the session cookie.
    pub fn sets_session(&self) -> bool {
        matches!(
            self.session,
            Some(
                SessionCookieUse::Issue
                    | SessionCookieUse::ReadAndIssue
                    | SessionCookieUse::ReadAndClear
            )
        )
    }

    /// Whether the endpoint is sent the account application's cookies.
    pub fn receives_account(&self) -> bool {
        self.account
    }

    /// Whether the endpoint's answer may set or clear the account
    /// application's cookies.
    pub fn sets_account(&self) -> bool {
        self.account
    }

    /// Whether the endpoint is sent the entries' correlation cookies.
    pub fn receives_entry(&self) -> bool {
        self.entry == Some(EntryCookieUse::Return)
    }

    /// Whether the endpoint's answer may set or clear correlation cookies.
    pub fn sets_entry(&self) -> bool {
        self.entry.is_some()
    }
}

/// The sign-in surface's methods whose answer delivers the session a
/// completed sign-in creates.
pub const ISSUING_METHODS: &[&str] = &[
    "/sid.v1.authn.AuthService/OpaqueLoginFinish",
    "/sid.v1.authn.AuthService/LegacyMigrateFinish",
    "/sid.v1.authn.AuthService/WebAuthnAuthenticationFinish",
    "/sid.v1.authn.AuthService/VerifyOtp",
    "/sid.v1.authn.AuthService/VerifyMagicLink",
    "/sid.v1.authn.AuthService/CompletePasswordReset",
];

/// The second factors that complete a pending sign-in: each reads that
/// context and delivers the session.
pub const PENDING_COMPLETING_METHODS: &[&str] = &[
    "/sid.v1.authn.AuthService/VerifyTotp",
    "/sid.v1.authn.AuthService/VerifyRecoveryCode",
];

/// The first-factor enrollment a pending sign-in is offered: each step reads
/// that context and delivers no session, since the enrolled factor completes
/// the sign-in afterwards.
pub const PENDING_ENROLLING_METHODS: &[&str] = &[
    "/sid.v1.authn.AuthService/StartTotpEnrollment",
    "/sid.v1.authn.AuthService/FinishTotpEnrollment",
];

/// The step-up of the browser's live session on the sign-in page: the
/// context read that offers it and the challenge request read the session.
pub const STEP_UP_READING_METHODS: &[&str] = &[
    "/sid.v1.authn.AuthService/GetSignInContext",
    "/sid.v1.authn.AuthService/RequestStepUp",
];

/// The step-up completion: it reads the session it elevates and sets that
/// session's rotated cookie.
pub const STEP_UP_COMPLETING_METHOD: &str = "/sid.v1.authn.AuthService/CompleteStepUp";

/// The sign-out of the installation's own browser session (the console's):
/// it reads the session it ends and clears its cookie.
pub const BROWSER_SIGN_OUT_METHOD: &str = "/sid.v1.authn.AuthService/EndBrowserSession";

/// The consent interaction: the sign-in page reviews and decides, for the
/// browser's session, the operation the authorization endpoint raised.
pub const CONSENT_METHODS: &[&str] = &[
    "/sid.v1.authn.AuthFlowService/GetConsent",
    "/sid.v1.authn.AuthFlowService/SubmitConsent",
    "/sid.v1.authn.AuthFlowService/GetFlowState",
];

/// The cookies of its issuer the CE endpoint `endpoint` (the path below
/// `/i/{handle}`) receives and sets: authorization reads the session for
/// single sign-on, the consent interaction reads it for the operation
/// authorization raised, end-session and the browser sign-out read and clear
/// it, a method admitting the browser's own session reads it, the sign-in ceremonies
/// that complete a session set it, a second factor completing a pending
/// sign-in (TOTP or a recovery code) reads that context first, the
/// first-factor enrollment it is offered only reads it, and a step-up of the
/// live session reads it, its completion also setting the rotated cookie. A
/// federated entry's start sets the
/// correlation cookie of the entry it starts and reads none; its return
/// reads and clears that cookie, may set a further entry's and sets the
/// session it admits. The account application below [`ACCOUNT_MOUNT`]
/// exchanges its own cookies on every endpoint of its mount and no issuer
/// cookie. Discovery, keys, token, UserInfo, introspection, revocation and
/// every other method use no cookie.
pub fn issuer_cookies(endpoint: &str) -> IssuerCookies {
    BrowserSurface::builtin().issuer_cookies(endpoint)
}

/// The methods an installation's pages call on its issuer path in the
/// browser's own session: SID's built-in ones and, explicitly enabled by the
/// host, its own services' (an edition's console API). Each is a method whose
/// access rule admits the caller's own session (`sid.v1.common.access`,
/// `CREDENTIAL_KIND_OWN_SESSION`), read from the methods' own declarations.
/// Describing a schema's access rules publishes none of its services: only a
/// service named here is.
#[derive(Debug, Clone, Default)]
pub struct BrowserSurface {
    own_session: std::collections::HashSet<String>,
    /// Pages of the host below the issuer (exact paths) that read the
    /// browser's session, each registered by name.
    session_pages: std::collections::HashSet<String>,
}

/// A host service named for a browser surface that its descriptor set does
/// not hold, or a descriptor set that does not decode.
#[derive(Debug, thiserror::Error)]
#[error("browser surface: {0}")]
pub struct SurfaceError(String);

impl BrowserSurface {
    /// SID's own surface: the own-session methods of every built-in service.
    pub fn builtin() -> &'static Self {
        &BUILTIN_SURFACE
    }

    /// This surface with the services `services` of the descriptor set
    /// `descriptors` enabled on it: every method of theirs admitting the
    /// caller's own session, one without an HTTP binding included. The pages
    /// call over gRPC-Web; an annotation declares an HTTP form, not a
    /// browser's access.
    #[cfg(feature = "issuer-routes")]
    pub fn with_services(
        mut self,
        descriptors: &[u8],
        services: &[&str],
    ) -> Result<Self, SurfaceError> {
        let pool = prost_reflect::DescriptorPool::decode(descriptors)
            .map_err(|e| SurfaceError(format!("the descriptor set does not decode: {e}")))?;
        for name in services {
            let service = pool
                .get_service_by_name(name)
                .ok_or_else(|| SurfaceError(format!("{name} is not in its descriptor set")))?;
            methods_admitting(
                OWN_SESSION,
                &pool,
                &service,
                |_| true,
                &mut self.own_session,
            );
        }
        Ok(self)
    }

    /// This surface with the host page at `path` (below the issuer, exact)
    /// reading the browser's session and setting none. Only a page registered
    /// here reads it: being a place the federated entry may return to does not
    /// make a page one.
    pub fn with_session_page(mut self, path: &str) -> Self {
        self.session_pages.insert(path.to_owned());
        self
    }

    /// Whether the browser RPC `method` (its gRPC path) admits the caller's
    /// own session on this surface: a page acting in the browser's session
    /// (the administration console) calls it with the session cookie, so the
    /// endpoint reads it.
    pub fn admits_own_session(&self, method: &str) -> bool {
        self.own_session.contains(method)
    }

    /// [`issuer_cookies`] on this surface.
    pub fn issuer_cookies(&self, endpoint: &str) -> IssuerCookies {
        use sid_core::models::entry_connection::{CALLBACK, START};
        // The account application's mount exchanges that application's cookies
        // only: its pages, its sign-in navigations and its calls.
        if endpoint.starts_with(ACCOUNT_MOUNT) || endpoint == ACCOUNT_MOUNT.trim_end_matches('/') {
            return IssuerCookies {
                account: true,
                ..IssuerCookies::default()
            };
        }
        match endpoint {
            START => {
                return IssuerCookies {
                    entry: Some(EntryCookieUse::Start),
                    ..IssuerCookies::default()
                };
            }
            CALLBACK => {
                return IssuerCookies {
                    session: Some(SessionCookieUse::Issue),
                    entry: Some(EntryCookieUse::Return),
                    ..IssuerCookies::default()
                };
            }
            _ => {}
        }
        let registration = match api_method(endpoint) {
            Some(REGISTRATION_OPENING_METHOD) => Some(RegistrationCookieUse::Open),
            Some(method) if REGISTRATION_CONTEXT_METHODS.contains(&method) => {
                Some(RegistrationCookieUse::Present)
            }
            _ => None,
        };
        let session = match endpoint {
            "/oauth2/authorize" => Some(SessionCookieUse::Read),
            page if self.session_pages.contains(page) => Some(SessionCookieUse::Read),
            "/oauth2/end-session" => Some(SessionCookieUse::ReadAndClear),
            _ => match api_method(endpoint) {
                Some(method)
                    if PENDING_COMPLETING_METHODS.contains(&method)
                        || method == STEP_UP_COMPLETING_METHOD
                        || completes_sign_in(method) =>
                {
                    Some(SessionCookieUse::ReadAndIssue)
                }
                Some(method) if ISSUING_METHODS.contains(&method) => Some(SessionCookieUse::Issue),
                Some(BROWSER_SIGN_OUT_METHOD) => Some(SessionCookieUse::ReadAndClear),
                Some(method)
                    if CONSENT_METHODS.contains(&method)
                        || PENDING_ENROLLING_METHODS.contains(&method)
                        || STEP_UP_READING_METHODS.contains(&method)
                        || self.admits_own_session(method) =>
                {
                    Some(SessionCookieUse::Read)
                }
                _ => None,
            },
        };
        let enrollment = match api_method(endpoint) {
            Some(ENROLLMENT_OPENING_METHOD) => Some(EnrollmentCookieUse::Open),
            Some(method) if ENROLLMENT_CONTEXT_METHODS.contains(&method) => {
                Some(EnrollmentCookieUse::Present)
            }
            _ => None,
        };
        IssuerCookies {
            session,
            entry: None,
            registration,
            enrollment,
            account: false,
        }
    }
}

/// Whether the browser RPC `method` (its gRPC path) admits the caller's own
/// session on SID's built-in surface ([`BrowserSurface::admits_own_session`]).
pub fn admits_own_session(method: &str) -> bool {
    BrowserSurface::builtin().admits_own_session(method)
}

/// SID's built-in surface: every built-in service's own-session methods with
/// an HTTP binding, read once from the built-in descriptor set; empty without
/// the route declarations. No service is named for it, so a method declared
/// for gRPC only (the RPC form of authorization, whose browser endpoint is
/// `/oauth2/authorize`) stays off it.
static BUILTIN_SURFACE: std::sync::LazyLock<BrowserSurface> = std::sync::LazyLock::new(|| {
    #[cfg(feature = "issuer-routes")]
    {
        BrowserSurface {
            own_session: builtin_methods_admitting(OWN_SESSION),
            session_pages: std::collections::HashSet::new(),
        }
    }
    #[cfg(not(feature = "issuer-routes"))]
    BrowserSurface::default()
});

/// Whether `method` (its gRPC path) is of SID's public API and admits a
/// client's own token (`CREDENTIAL_KIND_CLIENT`): an application's server
/// calls it as itself, with no user and no cookie. Read from the methods' own
/// declarations; a method declared for gRPC only is a management step, not of
/// the public API.
#[cfg(feature = "issuer-routes")]
pub fn admits_client_token(method: &str) -> bool {
    static METHODS: std::sync::LazyLock<std::collections::HashSet<String>> =
        std::sync::LazyLock::new(|| builtin_methods_admitting(CLIENT));
    METHODS.contains(method)
}

/// `sid.v1.common.CredentialKind.CREDENTIAL_KIND_OWN_SESSION`.
#[cfg(feature = "issuer-routes")]
const OWN_SESSION: i32 = 1;

/// `sid.v1.common.CredentialKind.CREDENTIAL_KIND_CLIENT`.
#[cfg(feature = "issuer-routes")]
const CLIENT: i32 = 3;

/// The gRPC paths of every built-in method with an HTTP binding whose access
/// rule admits the credential kind `kind`.
#[cfg(feature = "issuer-routes")]
fn builtin_methods_admitting(kind: i32) -> std::collections::HashSet<String> {
    let pool = prost_reflect::DescriptorPool::decode(sid_proto::FILE_DESCRIPTOR_SET)
        .expect("the built-in descriptor set decodes");
    let http = pool
        .get_extension_by_name("google.api.http")
        .expect("the built-in set carries the HTTP annotations");
    let mut methods = std::collections::HashSet::new();
    for service in pool.services() {
        methods_admitting(
            kind,
            &pool,
            &service,
            |method| method.options().has_extension(&http),
            &mut methods,
        );
    }
    methods
}

/// Add to `into` the gRPC paths of `service`'s methods (of `pool`) that
/// `on_surface` selects and whose access rule admits the credential kind
/// `kind`.
#[cfg(feature = "issuer-routes")]
fn methods_admitting(
    kind: i32,
    pool: &prost_reflect::DescriptorPool,
    service: &prost_reflect::ServiceDescriptor,
    on_surface: impl Fn(&prost_reflect::MethodDescriptor) -> bool,
    into: &mut std::collections::HashSet<String>,
) {
    use prost_reflect::Value;
    let Some(access) = pool.get_extension_by_name("sid.v1.common.access") else {
        // A set without the access option declares no such rule.
        return;
    };
    for method in service.methods() {
        let options = method.options();
        if !options.has_extension(&access) || !on_surface(&method) {
            continue;
        }
        let Value::Message(rule) = options.get_extension(&access).into_owned() else {
            continue;
        };
        let admits = rule
            .get_field_by_name("protected")
            .and_then(|protected| {
                protected.as_message().and_then(|protected| {
                    protected.get_field_by_name("credentials").map(|list| {
                        list.as_list()
                            .unwrap_or_default()
                            .iter()
                            .any(|admitted| admitted.as_enum_number() == Some(kind))
                    })
                })
            })
            .unwrap_or(false);
        if admits && rule.has_field_by_name("protected") {
            into.insert(format!("/{}/{}", service.full_name(), method.name()));
        }
    }
}

/// Whether the browser RPC `method` (its gRPC path) declares that it may
/// complete a pending sign-in (`sid.v1.common.ProtectedRule.sign_in_step`,
/// `SIGN_IN_STEP_COMPLETES`): its answer may set the completed session's
/// cookie, as a sign-in's completion does. Read from the methods' own
/// declarations.
#[cfg(feature = "issuer-routes")]
pub fn completes_sign_in(method: &str) -> bool {
    SIGN_IN_COMPLETING_METHODS.contains(method)
}

/// Without the route declarations no method is classified so.
#[cfg(not(feature = "issuer-routes"))]
pub fn completes_sign_in(_: &str) -> bool {
    false
}

/// The gRPC paths of every method declaring that it may complete a pending
/// sign-in, read once from the built-in descriptor set.
#[cfg(feature = "issuer-routes")]
static SIGN_IN_COMPLETING_METHODS: std::sync::LazyLock<std::collections::HashSet<String>> =
    std::sync::LazyLock::new(|| {
        use prost_reflect::{DescriptorPool, Value};
        /// `sid.v1.common.SignInStep.SIGN_IN_STEP_COMPLETES`.
        const COMPLETES: i32 = 2;
        let pool = DescriptorPool::decode(sid_proto::FILE_DESCRIPTOR_SET)
            .expect("the built-in descriptor set decodes");
        let access = pool
            .get_extension_by_name("sid.v1.common.access")
            .expect("sid/v1/common carries the access option");
        let mut methods = std::collections::HashSet::new();
        for service in pool.services() {
            for method in service.methods() {
                let options = method.options();
                if !options.has_extension(&access) {
                    continue;
                }
                let Value::Message(rule) = options.get_extension(&access).into_owned() else {
                    continue;
                };
                let completes = rule.has_field_by_name("protected")
                    && rule.get_field_by_name("protected").and_then(|protected| {
                        protected.as_message().and_then(|protected| {
                            protected
                                .get_field_by_name("sign_in_step")
                                .and_then(|step| step.as_enum_number())
                        })
                    }) == Some(COMPLETES);
                if completes {
                    methods.insert(format!("/{}/{}", service.full_name(), method.name()));
                }
            }
        }
        methods
    });

/// One HTTP route of an issuer method: its path segments, `None` for a
/// `{variable}` segment.
#[cfg(feature = "issuer-routes")]
type Route = Vec<Option<String>>;

/// The root routes of the root-addressed base issuer, read once from the
/// `google.api.http` rules: of every method bound under `/i/{issuer_handle}`,
/// each binding that names no issuer handle. The shared-host browser RPCs,
/// mounted under `/i/{handle}/api`, have no root binding and are not among
/// them.
#[cfg(feature = "issuer-routes")]
static ROOT_ROUTES: std::sync::LazyLock<Vec<Route>> = std::sync::LazyLock::new(|| {
    use prost_reflect::{DescriptorPool, Value};
    let pool = DescriptorPool::decode(sid_proto::FILE_DESCRIPTOR_SET)
        .expect("the built-in descriptor set decodes");
    let http = pool
        .get_extension_by_name("google.api.http")
        .expect("google/api/annotations.proto is in the descriptor set");
    let mut routes = Vec::new();
    for method in pool
        .services()
        .flat_map(|service| service.methods().collect::<Vec<_>>())
    {
        let options = method.options();
        if !options.has_extension(&http) {
            continue;
        }
        let Value::Message(rule) = options.get_extension(&http).into_owned() else {
            continue;
        };
        let mut patterns = Vec::new();
        http_patterns(&rule, &mut patterns);
        if !patterns.iter().any(|p| p.starts_with("/i/{issuer_handle}")) {
            continue;
        }
        routes.extend(
            patterns
                .iter()
                .filter(|p| !p.contains("{issuer_handle}"))
                .map(|p| {
                    p.split('/')
                        .skip(1)
                        .map(|segment| (!segment.starts_with('{')).then(|| segment.to_owned()))
                        .collect::<Route>()
                }),
        );
    }
    routes
});

/// Every path pattern of the HTTP rule `rule`, its additional bindings
/// included (`google/api/http.proto`).
#[cfg(feature = "issuer-routes")]
fn http_patterns(rule: &prost_reflect::DynamicMessage, out: &mut Vec<String>) {
    use prost_reflect::Value;
    for verb in ["get", "put", "post", "delete", "patch"] {
        if let Some(value) = rule.get_field_by_name(verb)
            && let Value::String(pattern) = value.as_ref()
            && !pattern.is_empty()
        {
            out.push(pattern.clone());
        }
    }
    if let Some(value) = rule.get_field_by_name("additional_bindings")
        && let Value::List(bindings) = value.as_ref()
    {
        for binding in bindings {
            if let Value::Message(binding) = binding {
                http_patterns(binding, out);
            }
        }
    }
}

/// `path` when it is a root route of the root-addressed base issuer (its
/// discovery, keys, UserInfo, OAuth and federated entry endpoints), the
/// endpoint path [`issuer_cookies`] classifies; `None` for any other path.
#[cfg(feature = "issuer-routes")]
pub fn root_issuer_endpoint(path: &str) -> Option<&str> {
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    ROOT_ROUTES
        .iter()
        .any(|route| {
            route.len() == segments.len()
                && route
                    .iter()
                    .zip(&segments)
                    .all(|(expected, segment)| match expected {
                        Some(literal) => literal == segment,
                        None => !segment.is_empty(),
                    })
        })
        .then_some(path)
}

#[cfg(test)]
mod tests;
