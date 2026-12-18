// SPDX-License-Identifier: AGPL-3.0-only
//! OpaqueRouter: dispatches OPAQUE operations to the suite a credential was
//! registered under, with that suite's own server setup.
//!
//! The router holds each suite it serves together with its setup: the
//! primary one, for new registrations, and any retained one a stored
//! credential still needs. A credential whose suite the router does not hold
//! is refused; a setup is never handed to another suite's provider.

use std::collections::HashMap;

use super::{
    CurveId, LoginState, OpaqueError, OpaqueOperations, OpaqueSetupHandle, SessionKey,
    StoredCredential,
};

/// One suite the router serves: its provider and the setup its credentials
/// were registered under.
struct Suite {
    provider: Box<dyn OpaqueOperations>,
    setup: OpaqueSetupHandle,
}

/// OPAQUE router over the suites an authority serves.
///
/// New registrations use the primary suite. Login uses the suite recorded
/// with the stored credential, under that suite's own setup.
pub struct OpaqueRouter {
    primary: CurveId,
    suites: HashMap<CurveId, Suite>,
}

impl OpaqueRouter {
    /// A router serving `primary` under `setup`, its stored setup.
    pub fn new(primary: Box<dyn OpaqueOperations>, setup: OpaqueSetupHandle) -> Self {
        let curve = primary.curve_id();
        Self {
            primary: curve,
            suites: HashMap::from([(
                curve,
                Suite {
                    provider: primary,
                    setup,
                },
            )]),
        }
    }

    /// Also verify credentials registered under `provider`'s suite, with the
    /// `setup` they were registered under. A suite the router serves
    /// already is refused: one suite has one setup.
    pub fn retaining(
        mut self,
        provider: Box<dyn OpaqueOperations>,
        setup: OpaqueSetupHandle,
    ) -> Result<Self, OpaqueError> {
        let curve = provider.curve_id();
        if self.suites.contains_key(&curve) {
            return Err(OpaqueError::InvalidSetup(format!(
                "a second setup for suite {curve}"
            )));
        }
        self.suites.insert(curve, Suite { provider, setup });
        Ok(self)
    }

    /// Primary curve used for new registrations.
    pub fn primary_curve(&self) -> CurveId {
        self.primary
    }

    fn primary_suite(&self) -> &Suite {
        self.suites
            .get(&self.primary)
            .expect("the primary suite is held from construction")
    }

    fn suite(&self, curve: CurveId) -> Result<&Suite, OpaqueError> {
        self.suites
            .get(&curve)
            .ok_or(OpaqueError::UnsupportedCurve(curve))
    }

    /// Whether the primary provider is FIPS-validated.
    pub fn is_fips(&self) -> bool {
        self.primary_suite().provider.is_fips()
    }

    /// Whether credentials registered under `curve` can sign in here.
    pub fn supports_curve(&self, curve: CurveId) -> bool {
        self.suites.contains_key(&curve)
    }

    /// Every suite whose credentials can sign in here.
    pub fn supported_curves(&self) -> Vec<CurveId> {
        self.suites.keys().copied().collect()
    }

    /// The primary suite's server setup.
    pub fn setup(&self) -> &OpaqueSetupHandle {
        &self.primary_suite().setup
    }

    // ── Registration (always the primary suite) ──

    /// Start OPAQUE registration under the primary suite.
    ///
    /// Returns `(response_bytes, state_bytes)`.
    pub fn registration_start(
        &self,
        request_bytes: &[u8],
        credential_id: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), OpaqueError> {
        let suite = self.primary_suite();
        suite
            .provider
            .registration_start(&suite.setup, request_bytes, credential_id)
    }

    /// Finish OPAQUE registration: the stored credential names the primary
    /// suite.
    pub fn registration_finish(
        &self,
        upload_bytes: &[u8],
    ) -> Result<StoredCredential, OpaqueError> {
        self.primary_suite()
            .provider
            .registration_finish(upload_bytes)
    }

    // ── Login (the credential's own suite) ──

    /// Start OPAQUE login under `context` (empty for an ordinary sign-in)
    /// with the suite and setup the credential was registered under.
    ///
    /// Returns `(response_bytes, login_state)`. The `LoginState` starts with
    /// the `CurveId` byte for [`login_finish`](Self::login_finish).
    pub fn login_start(
        &self,
        credential: &StoredCredential,
        request_bytes: &[u8],
        credential_id: &[u8],
        context: &[u8],
    ) -> Result<(Vec<u8>, LoginState), OpaqueError> {
        let suite = self.suite(credential.curve)?;
        suite.provider.login_start(
            &suite.setup,
            credential,
            request_bytes,
            credential_id,
            context,
        )
    }

    /// Fake OPAQUE login start for anti-enumeration.
    ///
    /// Uses the primary suite with no password file: a credential response
    /// with the timing of a real login, which the client cannot finish.
    pub fn fake_login_start(
        &self,
        request_bytes: &[u8],
        credential_id: &[u8],
    ) -> Result<Vec<u8>, OpaqueError> {
        let suite = self.primary_suite();
        suite
            .provider
            .fake_login_start(&suite.setup, request_bytes, credential_id)
    }

    /// Finish OPAQUE login under the `context` it started with, by the suite
    /// encoded in `LoginState`.
    ///
    /// Returns [`SessionKey`] on success.
    pub fn login_finish(
        &self,
        state: &LoginState,
        finalization_bytes: &[u8],
        context: &[u8],
    ) -> Result<SessionKey, OpaqueError> {
        let Some(&curve_byte) = state.0.first() else {
            return Err(OpaqueError::Deserialization(
                "empty login state".to_string(),
            ));
        };
        let curve = CurveId::try_from(curve_byte).map_err(|_| {
            OpaqueError::Deserialization(format!("unknown curve id in login state: {curve_byte}"))
        })?;
        self.suite(curve)?
            .provider
            .login_finish(state, finalization_bytes, context)
    }
}

impl std::fmt::Debug for OpaqueRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpaqueRouter")
            .field("primary", &self.primary)
            .field("suites", &self.suites.keys().collect::<Vec<_>>())
            .finish()
    }
}
