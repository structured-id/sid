// SPDX-License-Identifier: AGPL-3.0-only
//! OPAQUE protocol abstractions.
//!
//! [`OpaqueOperations`] is the trait boundary for OPAQUE operations bound to a
//! specific elliptic curve; implementations live in `sid-authn`. The
//! [`OpaqueRouter`] dispatching to them with each suite's own setup is here,
//! so every edition's router is this one.
//!
//! The low-level primitives are not here: `CryptoPrimitives` and its errors
//! belong to `sid-crypto`, independently of field-key management and the
//! identity engine.

use std::fmt;

mod router;
pub use router::OpaqueRouter;

use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use sid_crypto::CryptoError;
use thiserror::Error;

// ---------------------------------------------------------------------------
// CurveId
// ---------------------------------------------------------------------------

/// Elliptic curve identifier for OPAQUE cipher suite selection.
///
/// Stored alongside each profile's OPAQUE credential to enable
/// multi-curve dispatch by `OpaqueRouter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CurveId {
    /// Pallas curve (Pasta pair). CE default — native Halo2 field.
    Pallas = 0,
    /// Ristretto255 (Curve25519). RFC 9807 standard OPAQUE suite.
    Ristretto255 = 1,
    /// NIST P-256 (secp256r1). FIPS 186-4.
    P256 = 2,
    /// NIST P-384 (secp384r1). CNSA 1.0.
    P384 = 3,
    /// NIST P-521 (secp521r1). CNSA 2.0 / maximum classical security.
    P521 = 4,
}

impl CurveId {
    /// Security level in bits.
    pub fn security_bits(self) -> u32 {
        match self {
            Self::Pallas | Self::Ristretto255 | Self::P256 => 128,
            Self::P384 => 192,
            Self::P521 => 256,
        }
    }

    /// Whether this curve is FIPS-approved (NIST curves only).
    pub fn is_fips_curve(self) -> bool {
        matches!(self, Self::P256 | Self::P384 | Self::P521)
    }
}

impl fmt::Display for CurveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pallas => write!(f, "pallas"),
            Self::Ristretto255 => write!(f, "ristretto255"),
            Self::P256 => write!(f, "p256"),
            Self::P384 => write!(f, "p384"),
            Self::P521 => write!(f, "p521"),
        }
    }
}

impl TryFrom<u8> for CurveId {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Pallas),
            1 => Ok(Self::Ristretto255),
            2 => Ok(Self::P256),
            3 => Ok(Self::P384),
            4 => Ok(Self::P521),
            _ => Err(CryptoError::Provider(format!(
                "unknown curve id: {}",
                value
            ))),
        }
    }
}

impl std::str::FromStr for CurveId {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "pallas" => Ok(Self::Pallas),
            "ristretto255" | "ristretto" => Ok(Self::Ristretto255),
            "p256" | "p-256" | "secp256r1" => Ok(Self::P256),
            "p384" | "p-384" | "secp384r1" => Ok(Self::P384),
            "p521" | "p-521" | "secp521r1" => Ok(Self::P521),
            _ => Err(CryptoError::Provider(format!("unknown curve: {}", s))),
        }
    }
}

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

/// Errors from OPAQUE protocol operations.
#[derive(Debug, Error)]
pub enum OpaqueError {
    #[error("OPAQUE protocol error: {0}")]
    Protocol(String),

    #[error("unsupported curve: {0}")]
    UnsupportedCurve(CurveId),

    #[error("curve mismatch: expected {expected}, got {actual}")]
    CurveMismatch { expected: CurveId, actual: CurveId },

    #[error("invalid server setup: {0}")]
    InvalidSetup(String),

    /// The credential was registered under a server setup this router does
    /// not hold (lost, replaced or never retained): it cannot sign in here,
    /// and no other setup is tried in its place.
    #[error("the credential's server setup {0} is not held")]
    UnknownSetup(OpaqueSetupId),

    #[error("deserialization failed: {0}")]
    Deserialization(String),
}

// ---------------------------------------------------------------------------
// Opaque types (curve-erased wrappers)
// ---------------------------------------------------------------------------

/// Handle to a serialized `ServerSetup` (curve-erased).
///
/// Internally contains the curve-specific `ServerSetup` bytes.
/// Contains the server's long-term key pair — debug prints `[REDACTED]`.
pub struct OpaqueSetupHandle(pub Vec<u8>);

impl fmt::Debug for OpaqueSetupHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OpaqueSetupHandle")
            .field(&format_args!("[REDACTED {} bytes]", self.0.len()))
            .finish()
    }
}

/// The exact server setup a credential was registered under: a digest of the
/// curve and the setup's serialized material. Two setups of one curve have
/// different ids, so a credential signs in only under its own.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OpaqueSetupId(pub [u8; 32]);

impl OpaqueSetupId {
    /// The id of `setup` serving `curve`.
    pub fn of(curve: CurveId, setup: &OpaqueSetupHandle) -> Self {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"sid/opaque/server-setup\0");
        hash.update([curve as u8]);
        hash.update(&setup.0);
        Self(hash.finalize().into())
    }
}

impl fmt::Display for OpaqueSetupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for OpaqueSetupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueSetupId({self})")
    }
}

/// Stored credential for a profile (curve-erased): the serialized
/// `ServerRegistration<CS>` with the suite and the exact setup it was
/// registered under.
pub struct StoredCredential {
    /// Which curve this credential was registered under.
    pub curve: CurveId,
    /// The server setup it was registered under.
    pub setup: OpaqueSetupId,
    /// Serialized `ServerRegistration<CS>` bytes.
    pub data: Vec<u8>,
}

impl fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredential")
            .field("curve", &self.curve)
            .field("setup", &self.setup)
            .field(
                "data",
                &format_args!("[REDACTED {} bytes]", self.data.len()),
            )
            .finish()
    }
}

/// Login state between `login_start` and `login_finish` (curve-erased).
///
/// A provider's state starts with its `CurveId` byte; the router's leads with
/// the setup the exchange began under, then holds that provider's state.
/// Contains ephemeral server key material — debug prints `[REDACTED]`; kept
/// between replicas only sealed.
#[derive(Serialize, Deserialize)]
pub struct LoginState(pub Vec<u8>);

impl fmt::Debug for LoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LoginState")
            .field(&format_args!("[REDACTED {} bytes]", self.0.len()))
            .finish()
    }
}

/// Session key material from successful OPAQUE login.
///
/// Wrapped in `Secret` — zeroed on drop, `[REDACTED]` in Debug.
/// Access raw bytes via `expose_secret()`.
pub struct SessionKey(SecretBox<Vec<u8>>);

impl SessionKey {
    /// Create a new session key from raw bytes.
    ///
    /// The bytes are moved into `Secret` for zeroize-on-drop protection.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
    }

    /// Access the raw session key bytes.
    ///
    /// Explicit access via `expose_secret()` pattern — visible in code review.
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SessionKey").field(&"[REDACTED]").finish()
    }
}

// ---------------------------------------------------------------------------
// OpaqueOperations trait
// ---------------------------------------------------------------------------

/// OPAQUE protocol operations for a specific curve.
///
/// Each implementation wraps a typed `opaque_ke::CipherSuite` internally:
/// - `RistrettoOpaque` wraps `OpaqueServer<DefaultCipherSuite>`
/// - `PallasOpaque` wraps `OpaqueServer<PallasCipherSuite>`
/// - `P256Opaque` wraps `OpaqueServer<P256CipherSuite>`
/// - `P384Opaque` wraps `OpaqueServer<P384CipherSuite>`
/// - `P521Opaque` wraps `OpaqueServer<P521CipherSuite>`
pub trait OpaqueOperations: Send + Sync {
    /// Which curve this provider handles.
    fn curve_id(&self) -> CurveId;

    /// Security level in bits.
    fn security_bits(&self) -> u32;

    /// Whether the underlying crypto is FIPS-validated.
    fn is_fips(&self) -> bool;

    /// KSF (Key Stretching Function) used: `"argon2"` or `"pbkdf2"`.
    fn ksf_id(&self) -> &'static str;

    /// Create a new `ServerSetup` (keypair generation).
    ///
    /// If `rng_seed` is `Some`, seeds a deterministic CSPRNG from the first 32 bytes
    /// (for reproducible testing / setup persistence). If `None`, uses OS entropy.
    fn create_setup(&self, rng_seed: Option<&[u8]>) -> Result<OpaqueSetupHandle, OpaqueError>;

    /// Deserialize a `ServerSetup` from storage.
    fn setup_from_bytes(&self, bytes: &[u8]) -> Result<OpaqueSetupHandle, OpaqueError>;

    /// OPAQUE registration: process client's `RegistrationRequest`.
    ///
    /// Returns `(response_bytes, state_bytes)`.
    fn registration_start(
        &self,
        setup: &OpaqueSetupHandle,
        request_bytes: &[u8],
        credential_id: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), OpaqueError>;

    /// OPAQUE registration: finalize with client's `RegistrationUpload`.
    /// Returns the serialized `ServerRegistration<CS>` (the password file);
    /// the caller records the setup it was registered under.
    fn registration_finish(&self, upload_bytes: &[u8]) -> Result<Vec<u8>, OpaqueError>;

    /// OPAQUE login: process client's `CredentialRequest` under `context`
    /// (RFC 9807 §6: empty for an ordinary sign-in, the purpose's binding for
    /// a sign-in inside another operation; the client must use the same).
    ///
    /// Returns `(response_bytes, login_state)`.
    fn login_start(
        &self,
        setup: &OpaqueSetupHandle,
        credential: &StoredCredential,
        request_bytes: &[u8],
        credential_id: &[u8],
        context: &[u8],
    ) -> Result<(Vec<u8>, LoginState), OpaqueError>;

    /// Fake OPAQUE login start for nonexistent users (anti-enumeration).
    ///
    /// Calls `ServerLogin::start` with `None` password file — produces a
    /// credential response with identical timing to a real login, but the
    /// client will inevitably fail at `login_finish`.
    fn fake_login_start(
        &self,
        setup: &OpaqueSetupHandle,
        request_bytes: &[u8],
        credential_id: &[u8],
    ) -> Result<Vec<u8>, OpaqueError>;

    /// OPAQUE login: finalize with client's `CredentialFinalization` under the
    /// `context` the login started with.
    fn login_finish(
        &self,
        state: &LoginState,
        finalization_bytes: &[u8],
        context: &[u8],
    ) -> Result<SessionKey, OpaqueError>;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests;
