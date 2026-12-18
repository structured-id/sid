// SPDX-License-Identifier: AGPL-3.0-only
//! OpaqueRouter: dispatches OPAQUE operations to the exact server setup a
//! credential was registered under, with that setup's own suite.
//!
//! The router holds each setup it serves together with its provider: the
//! primary one, for new registrations, and any retained one a stored
//! credential still needs. A credential is selected by its recorded setup,
//! never by its curve alone: one whose setup the router does not hold is
//! refused, and no other setup is tried in its place.

use std::collections::HashMap;

use super::{
    CurveId, LoginState, OpaqueError, OpaqueOperations, OpaqueSetupHandle, OpaqueSetupId,
    SessionKey, StoredCredential,
};

/// Length of the setup id leading a router's login state.
const SETUP_ID_LEN: usize = 32;

/// One setup the router serves, with the provider of its suite.
struct Suite {
    provider: Box<dyn OpaqueOperations>,
    setup: OpaqueSetupHandle,
}

/// OPAQUE router over the setups an authority serves.
///
/// New registrations use the primary setup. Login uses the setup recorded
/// with the stored credential.
pub struct OpaqueRouter {
    primary: OpaqueSetupId,
    suites: HashMap<OpaqueSetupId, Suite>,
}

impl OpaqueRouter {
    /// A router serving `primary`'s suite under `setup`, its stored setup.
    pub fn new(primary: Box<dyn OpaqueOperations>, setup: OpaqueSetupHandle) -> Self {
        let id = OpaqueSetupId::of(primary.curve_id(), &setup);
        Self {
            primary: id,
            suites: HashMap::from([(
                id,
                Suite {
                    provider: primary,
                    setup,
                },
            )]),
        }
    }

    /// Also verify credentials registered under `setup` with `provider`'s
    /// suite. A setup the router serves already is refused.
    pub fn retaining(
        mut self,
        provider: Box<dyn OpaqueOperations>,
        setup: OpaqueSetupHandle,
    ) -> Result<Self, OpaqueError> {
        let id = OpaqueSetupId::of(provider.curve_id(), &setup);
        if self.suites.contains_key(&id) {
            return Err(OpaqueError::InvalidSetup(format!(
                "setup {id} is already served"
            )));
        }
        self.suites.insert(id, Suite { provider, setup });
        Ok(self)
    }

    /// Primary curve used for new registrations.
    pub fn primary_curve(&self) -> CurveId {
        self.primary_suite().provider.curve_id()
    }

    /// The setup new registrations are recorded under.
    pub fn primary_setup_id(&self) -> OpaqueSetupId {
        self.primary
    }

    fn primary_suite(&self) -> &Suite {
        self.suites
            .get(&self.primary)
            .expect("the primary setup is held from construction")
    }

    /// The setup `credential` was registered under, with its suite.
    fn suite_of(&self, credential: &StoredCredential) -> Result<&Suite, OpaqueError> {
        let suite = self
            .suites
            .get(&credential.setup)
            .ok_or(OpaqueError::UnknownSetup(credential.setup))?;
        let served = suite.provider.curve_id();
        if served != credential.curve {
            return Err(OpaqueError::CurveMismatch {
                expected: served,
                actual: credential.curve,
            });
        }
        Ok(suite)
    }

    /// Whether the primary provider is FIPS-validated.
    pub fn is_fips(&self) -> bool {
        self.primary_suite().provider.is_fips()
    }

    /// Whether credentials registered under `curve` can sign in here.
    pub fn supports_curve(&self, curve: CurveId) -> bool {
        self.suites.values().any(|s| s.provider.curve_id() == curve)
    }

    /// Every suite whose credentials can sign in here.
    pub fn supported_curves(&self) -> Vec<CurveId> {
        let mut curves: Vec<CurveId> = self
            .suites
            .values()
            .map(|s| s.provider.curve_id())
            .collect();
        curves.sort_by_key(|c| *c as u8);
        curves.dedup();
        curves
    }

    /// The primary setup.
    pub fn setup(&self) -> &OpaqueSetupHandle {
        &self.primary_suite().setup
    }

    // ── Registration (always the primary setup) ──

    /// Start OPAQUE registration under the primary setup.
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

    /// Finish OPAQUE registration: the stored credential records the primary
    /// setup and its suite.
    pub fn registration_finish(
        &self,
        upload_bytes: &[u8],
    ) -> Result<StoredCredential, OpaqueError> {
        let suite = self.primary_suite();
        Ok(StoredCredential {
            curve: suite.provider.curve_id(),
            setup: self.primary,
            data: suite.provider.registration_finish(upload_bytes)?,
        })
    }

    // ── Login (the credential's own setup) ──

    /// Start OPAQUE login under `context` (empty for an ordinary sign-in)
    /// with the setup the credential was registered under.
    ///
    /// Returns `(response_bytes, login_state)`. The `LoginState` names that
    /// setup, then holds its provider's state, so
    /// [`login_finish`](Self::login_finish) completes the exchange under the
    /// setup it began with.
    pub fn login_start(
        &self,
        credential: &StoredCredential,
        request_bytes: &[u8],
        credential_id: &[u8],
        context: &[u8],
    ) -> Result<(Vec<u8>, LoginState), OpaqueError> {
        let suite = self.suite_of(credential)?;
        let (response, state) = suite.provider.login_start(
            &suite.setup,
            credential,
            request_bytes,
            credential_id,
            context,
        )?;
        let mut bound = Vec::with_capacity(SETUP_ID_LEN + state.0.len());
        bound.extend_from_slice(&credential.setup.0);
        bound.extend_from_slice(&state.0);
        Ok((response, LoginState(bound)))
    }

    /// Fake OPAQUE login start for anti-enumeration.
    ///
    /// Uses the primary setup with no password file: a credential response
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

    /// Finish OPAQUE login under the `context` it started with, by the setup
    /// `state` names: an exchange whose setup this router does not hold is
    /// refused, never completed by another setup's provider.
    ///
    /// Returns [`SessionKey`] on success.
    pub fn login_finish(
        &self,
        state: &LoginState,
        finalization_bytes: &[u8],
        context: &[u8],
    ) -> Result<SessionKey, OpaqueError> {
        let Some((setup, provider_state)) = state.0.split_first_chunk::<SETUP_ID_LEN>() else {
            return Err(OpaqueError::Deserialization(
                "login state names no setup".to_string(),
            ));
        };
        let setup = OpaqueSetupId(*setup);
        let suite = self
            .suites
            .get(&setup)
            .ok_or(OpaqueError::UnknownSetup(setup))?;
        let Some(&curve_byte) = provider_state.first() else {
            return Err(OpaqueError::Deserialization(
                "empty login state".to_string(),
            ));
        };
        let curve = CurveId::try_from(curve_byte).map_err(|_| {
            OpaqueError::Deserialization(format!("unknown curve id in login state: {curve_byte}"))
        })?;
        let served = suite.provider.curve_id();
        if served != curve {
            return Err(OpaqueError::CurveMismatch {
                expected: served,
                actual: curve,
            });
        }
        suite.provider.login_finish(
            &LoginState(provider_state.to_vec()),
            finalization_bytes,
            context,
        )
    }
}

impl std::fmt::Debug for OpaqueRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpaqueRouter")
            .field("primary", &self.primary)
            .field("setups", &self.suites.keys().collect::<Vec<_>>())
            .finish()
    }
}
