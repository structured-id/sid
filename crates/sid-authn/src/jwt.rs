// SPDX-License-Identifier: AGPL-3.0-only
//! JWT Service — EdDSA (Ed25519) access tokens and OIDC ID tokens.
//!
//! Handles signing, validation, and JWK Set generation for StructuredID.
//! Default algorithm: EdDSA (Ed25519) per architecture spec.

use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, TokenData, Validation, decode, decode_header,
    encode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sid_core::{
    Error as SidError, Result as SidResult,
    models::{Session, SigningAlgorithm, dpop::DPopBinding},
};

/// Lifetime of a back-channel logout token. It covers the delivery retries
/// (about 90 s with backoff and request timeouts) and nothing more.
const LOGOUT_TOKEN_TTL_SECS: i64 = 120;

/// Who issues a token: the `iss` it carries and the key that signs it.
///
/// SID's own sign-in sessions are issued by the installation ([`JwtService`]);
/// tokens for an application are issued by its OIDC issuer
/// ([`crate::issuer::IssuerSigner`]).
pub trait TokenSigner {
    /// The exact `iss` value.
    fn iss(&self) -> &str;
    /// Sign `claims`, naming the key in `kid`; `typ` sets the JWS type.
    fn sign_claims<T: Serialize>(&self, typ: Option<&str>, claims: &T) -> SidResult<String>;
    /// [`Self::sign_claims`] with a key of `algorithm`; without one nothing
    /// is signed, never in another algorithm.
    fn sign_claims_as<T: Serialize>(
        &self,
        algorithm: SigningAlgorithm,
        typ: Option<&str>,
        claims: &T,
    ) -> SidResult<String>;
}

impl TokenSigner for JwtService {
    fn iss(&self) -> &str {
        &self.issuer
    }

    fn sign_claims<T: Serialize>(&self, typ: Option<&str>, claims: &T) -> SidResult<String> {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.key_id.clone());
        if let Some(typ) = typ {
            header.typ = Some(typ.to_owned());
        }
        encode(&header, claims, &self.encoding_key)
            .map_err(|e| SidError::Internal(format!("JWT encoding failed: {}", e)))
    }

    /// The installation key is Ed25519 only.
    fn sign_claims_as<T: Serialize>(
        &self,
        algorithm: SigningAlgorithm,
        typ: Option<&str>,
        claims: &T,
    ) -> SidResult<String> {
        match algorithm {
            SigningAlgorithm::EdDSA => self.sign_claims(typ, claims),
            SigningAlgorithm::Rs256 => Err(SidError::Internal(
                "the installation key does not sign RS256".into(),
            )),
        }
    }
}

/// Verifies SID access tokens with the public key alone.
///
/// Services that only accept tokens hold this, never the signing key, so a
/// compromised verifier cannot mint tokens.
#[derive(Clone)]
pub struct TokenVerifier {
    /// The key of the installation's own session tokens; none in a host that
    /// issues no session tokens, which then accepts none.
    decoding_key: Option<DecodingKey>,
    issuer: String,
    /// The account API's tokens, when this installation serves the account
    /// integration's API.
    account: Option<std::sync::Arc<crate::account_api::AccountApiVerifier>>,
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenVerifier")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// A verified access token presented to the installation's services.
#[derive(Debug)]
pub enum VerifiedAccess {
    /// The installation's own token: a sign-in session, PAT or impersonation.
    Session(AccessTokenClaims),
    /// An account API token of the account integration.
    AccountApi(crate::account_api::AccountApiToken),
}

impl TokenVerifier {
    /// Build a verifier from an Ed25519 public key in PEM format.
    pub fn new(public_key_pem: &[u8], issuer: String) -> SidResult<Self> {
        let decoding_key = DecodingKey::from_ed_pem(public_key_pem)
            .map_err(|e| SidError::Internal(format!("Invalid Ed25519 public key: {}", e)))?;
        Ok(Self {
            decoding_key: Some(decoding_key),
            issuer,
            account: None,
        })
    }

    /// A verifier of a host that issues no session tokens of its own: it
    /// accepts only the account API's tokens, verified by `account`.
    pub fn account_api_only(
        issuer: String,
        account: std::sync::Arc<crate::account_api::AccountApiVerifier>,
    ) -> Self {
        Self {
            decoding_key: None,
            issuer,
            account: Some(account),
        }
    }

    /// Accept the account integration's API tokens, verified by `account`.
    pub fn with_account_api(
        mut self,
        account: std::sync::Arc<crate::account_api::AccountApiVerifier>,
    ) -> Self {
        self.account = Some(account);
        self
    }

    /// Verify `token` as either kind the installation's services accept: an
    /// account API token when it is an access token (`at+jwt`, RFC 9068
    /// §2.1) of the account integration's issuer, the installation's own
    /// token otherwise. An installation whose base issuer lives at its root
    /// origin signs both kinds under one `iss`, so the type tells them apart.
    /// The `iss` and `typ` read before the signature only pick the verifier;
    /// each verifies both exactly.
    pub async fn verify(&self, token: &str) -> SidResult<VerifiedAccess> {
        if let Some(account) = &self.account
            && unverified_issuer(token).as_deref() == Some(account.issuer())
            && is_typed_access_token(token)
        {
            return account.verify(token).await.map(VerifiedAccess::AccountApi);
        }
        self.validate_access_token(token)
            .map(VerifiedAccess::Session)
    }

    /// Validate the installation's own session token and return its claims:
    /// its key and exact `iss`, the session token's kind (JWS `typ` JWT and
    /// no requesting client) and exactly the installation's own audience. The
    /// kind and audience are checked here, by the receiver, not left to the
    /// JWT library's audience setting, which admits any token that also names
    /// the issuer. An application's access token (`at+jwt`, RFC 9068 §2.1) or
    /// a logout token (`logout+jwt`) of the same key is refused.
    ///
    /// The token of a sign-in still owing its second factor is refused: it
    /// authenticates only that sign-in's completion
    /// ([`Self::validate_pending_access_token`]).
    pub fn validate_access_token(&self, token: &str) -> SidResult<AccessTokenClaims> {
        let claims = self.validate_session_token(token)?;
        if awaits_second_factor(&claims) {
            return Err(SidError::AuthenticationFailed(
                "Invalid token: the sign-in still owes its second factor".into(),
            ));
        }
        Ok(claims)
    }

    /// Validate, as [`Self::validate_access_token`] does, the token of a
    /// sign-in that still owes its second factor, and nothing else: what
    /// completes that sign-in accepts it.
    pub fn validate_pending_access_token(&self, token: &str) -> SidResult<AccessTokenClaims> {
        let claims = self.validate_session_token(token)?;
        if !awaits_second_factor(&claims) {
            return Err(SidError::AuthenticationFailed(
                "Invalid token: not a sign-in owing its second factor".into(),
            ));
        }
        Ok(claims)
    }

    /// The checks every installation session token passes.
    fn validate_session_token(&self, token: &str) -> SidResult<AccessTokenClaims> {
        let refused = |why: &str| SidError::AuthenticationFailed(format!("Invalid token: {why}"));
        let Some(key) = &self.decoding_key else {
            return Err(refused("this installation issues no session tokens"));
        };
        // RFC 7519 §5.1: `typ` JWT (case-insensitive), or absent.
        let typ = decode_header(token)
            .map_err(|e| refused(&e.to_string()))?
            .typ
            .unwrap_or_default();
        if !typ.is_empty() && !typ.eq_ignore_ascii_case("JWT") {
            return Err(refused("not the installation's session token"));
        }
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.validate_aud = false;
        validation.set_required_spec_claims(&["sub", "iss", "exp", "iat", "aud"]);

        let claims = decode::<AccessTokenClaims>(token, key, &validation)
            .map_err(|e| refused(&e.to_string()))?
            .claims;
        if claims.aud != [self.issuer.as_str()] {
            return Err(refused("issued for another audience"));
        }
        if claims.client_id.is_some() {
            return Err(refused("issued to an application"));
        }
        Ok(claims)
    }

    /// The issuer this verifier accepts.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}

/// Whether `claims` are of a sign-in's pending second-factor context: its
/// token carries that context's only scope.
fn awaits_second_factor(claims: &AccessTokenClaims) -> bool {
    claims.scope == sid_core::models::session::SECOND_FACTOR_SCOPE
}

/// JWT Service for issuing and validating tokens.
///
/// Contains the Ed25519 signing key — custom Debug prints `[REDACTED]`
/// for `encoding_key` to prevent accidental key leakage in logs.
pub struct JwtService {
    encoding_key: EncodingKey,
    /// Shared with the services that only verify, which hold no signing key.
    verifier: std::sync::Arc<TokenVerifier>,
    decoding_key: DecodingKey,
    issuer: String,
    /// The lifetimes every token this installation issues is given, whoever
    /// signs it.
    issuance: TokenIssuance,
    /// Base64url-encoded SHA-256 thumbprint of the public key (used as `kid`)
    key_id: String,
    /// Raw public key bytes (32 bytes Ed25519) for JWK Set
    public_key_bytes: Vec<u8>,
}

impl fmt::Debug for JwtService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtService")
            .field("encoding_key", &"[REDACTED]")
            .field("decoding_key", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("issuance", &self.issuance)
            .field("key_id", &self.key_id)
            .finish()
    }
}

/// DPoP confirmation claim (RFC 9449 §7.1).
/// Embedded in access token's `cnf` claim when DPoP-bound.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CnfClaim {
    /// JWK Thumbprint of the client's DPoP key.
    pub jkt: String,
}

/// Access token claims (JWT payload).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    /// Subject, polymorphic: the ProfileId for the installation's own session
    /// and for its own users at its own applications, the stored BindingId
    /// (opaque UUIDv7, no prefix) for an external or contour recipient, a
    /// client_id for a client acting for itself. Both identifiers are UUIDs,
    /// so the syntax says nothing: never read a ProfileId from `sub`.
    pub sub: String,
    /// The ProfileId, present only in the installation's own tokens (session,
    /// PAT, impersonation); never in a token issued to an application.
    /// Internal gRPC endpoints MUST extract ProfileId from `pid`, never from `sub`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<String>,
    /// Issuer URL
    pub iss: String,
    /// Audiences: the application's client_id for a token issued to one, the
    /// issuer for the installation's own session token.
    pub aud: Vec<String>,
    /// The client an application token was issued to (RFC 9068 §2.2);
    /// absent in the installation's own session tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Expiration (Unix timestamp)
    pub exp: i64,
    /// Issued at (Unix timestamp)
    pub iat: i64,
    /// Time when the user actually authenticated (Unix timestamp).
    /// Used by sid-proxy for session decay calculation.
    pub auth_time: i64,
    /// Authentication Context Class Reference (OIDC).
    /// Maps to AuthLevel: basic, standard, elevated, critical.
    pub acr: String,
    /// Scopes (space-separated)
    pub scope: String,
    /// Roles (space-separated)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub roles: String,
    /// Session ID
    pub sid: String,
    /// Authentication Methods References (RFC 8176).
    /// Lists the methods used during authentication (e.g., "pwd", "otp", "hwk").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// JWT ID
    pub jti: String,
    /// DPoP confirmation (RFC 9449). Present when token is DPoP-bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CnfClaim>,
    /// RFC 8693 §4.1: Actor claim for token exchange (impersonation/delegation).
    /// Contains `sub` = the acting party (machine user client_id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActClaim>,
    /// The kind of credential a token for a resource is, set by the issuance
    /// path that produced it; absent from the installation's own tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_kind: Option<IssuedCredential>,
}

/// The kind of credential a resource access token is, in the vocabulary of
/// the method access contract (`sid.v1.common.CredentialKind`): what the
/// issuance path authorized, never inferred from the token's subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuedCredential {
    /// Obtained by an application for a user (authorization code, device
    /// grant, refresh of either).
    Delegated,
    /// Obtained by a client for itself (client credentials, RFC 6749 §4.4):
    /// a machine user, an OAuth client or a provisioning connector.
    Client,
    /// Obtained for a user for the account API the installation's account
    /// integration registers: the user's own account in an application
    /// session, without administrator authority.
    AccountApi,
}

/// JWS `typ` of an access token issued to an application (RFC 9068 §2.1).
pub const ACCESS_TOKEN_TYP: &str = "at+jwt";

/// Who an access token is issued to.
#[derive(Debug, Clone, Copy)]
pub enum TokenAudience<'a> {
    /// The installation's own services: `aud` is the issuer.
    Installation,
    /// A protected resource: `aud` is its resource indicator, `client_id` the
    /// requesting client, and the token is typed `at+jwt` (RFC 9068 §2.1,
    /// §2.2). The client is not an audience by requesting the token.
    Resource {
        indicator: &'a str,
        client_id: &'a str,
        /// What the grant behind the token is, as the token states it.
        grant: UserGrant,
    },
}

/// The grant an application obtained a user's resource token under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserGrant {
    /// An application's ordinary grant for its user.
    Delegated,
    /// A grant for the account API the installation's account integration
    /// registers.
    AccountApi,
}

impl From<UserGrant> for IssuedCredential {
    fn from(grant: UserGrant) -> Self {
        match grant {
            UserGrant::Delegated => Self::Delegated,
            UserGrant::AccountApi => Self::AccountApi,
        }
    }
}

/// What a client acting for itself is issued (OAuth client credentials).
#[derive(Debug, Clone, Copy)]
pub struct ClientGrant<'a> {
    /// The resource indicator the token is for (`aud`, RFC 8707 §2).
    pub resource: &'a str,
    /// The requesting client (RFC 9068 §2.2).
    pub client_id: &'a str,
    /// The client's own principal (`sub`).
    pub subject: &'a str,
    /// The credential the client authenticated with (`sid`).
    pub credential: &'a str,
    pub scopes: &'a [String],
    /// The request's DPoP key, binding the token to it (RFC 9449 §6).
    pub dpop: Option<&'a DPopBinding>,
    /// The client's own lifetime cap; never extends the issuer's.
    pub max_lifetime: Option<SignedDuration>,
}

/// RFC 8693 §4.1 actor claim.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActClaim {
    /// Subject of the acting party (e.g., machine user client_id).
    pub sub: String,
}

/// ID token claims (OIDC Core 1.0 §2): the authentication and the subject.
/// Profile claims are never here: they reach the recipient through
/// UserInfo, from the holder's approved disclosure.
#[derive(Debug, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    /// Time when the user actually authenticated (Unix timestamp).
    pub auth_time: i64,
    /// Authentication Context Class Reference (OIDC).
    pub acr: String,
    /// Authentication Methods References (RFC 8176).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// Session ID (used for back-channel logout and RP-initiated logout).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,

    /// Profile claims an issuer disclosed to this client in its ID token
    /// (OIDC Core 1.0 §5.1), read by a consumer from a verified token. This
    /// issuer never sets them: its Profile claims reach UserInfo from the
    /// holder's approved disclosure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,

    /// The Binding presentation a SID installation's federation return
    /// carries (`crate::federated_entry::PRESENTATION_CLAIM`): the holder's
    /// proof for this one sign-in, a JWS in General JSON Serialization. It
    /// is carried here only, never in an access token.
    #[serde(
        rename = "https://structured.id/claims/binding-presentation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub binding_presentation: Option<serde_json::Value>,

    /// The participant certificate of the installation that issued the
    /// presentation's passport, then its issuers, as standard base64 DER
    /// (the `x5c` form, RFC 7517 4.7), when it was received beside it
    /// (`crate::federated_entry::ISSUER_SITE_CLAIM`): where that
    /// installation publishes, nothing more.
    #[serde(
        rename = "https://structured.id/claims/binding-issuer-site",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub binding_issuer_site: Option<Vec<String>>,
    /// The confirmation that the invitation the recipient's signed request
    /// named was delivered to this holder
    /// ([`sid_core::models::InvitationConfirmation`]).
    #[serde(
        rename = "https://structured.id/claims/invitation-confirmation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub invitation_confirmation: Option<serde_json::Value>,
}

/// Back-channel logout token claims (OpenID Connect Back-Channel Logout 1.0).
///
/// Sent to RP's `backchannel_logout_uri` to notify of session termination.
#[derive(Debug, Serialize, Deserialize)]
pub struct LogoutTokenClaims {
    /// Subject as the RP knows it (pairwise for a pairwise client).
    pub sub: String,
    /// Issuer URL.
    pub iss: String,
    /// Audience (client_id of the RP).
    pub aud: String,
    /// Issued at (Unix timestamp).
    pub iat: i64,
    /// Expiry (Unix timestamp), OIDC Back-Channel Logout 1.0 §2.4.
    pub exp: i64,
    /// JWT ID (unique, for replay detection by RP).
    pub jti: String,
    /// Logout event claim (required by spec).
    /// Must contain `{"http://schemas.openid.net/event/backchannel-logout": {}}`.
    pub events: serde_json::Value,
    /// Session ID (identifies the specific session being terminated).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

/// JWK Set response for `/.well-known/jwks.json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

/// One public key of a JWKS, by its `kty`: an Ed25519 key (OKP, RFC 8037 §2)
/// or an RSA key (RFC 7518 §6.3.1). Members are base64url without padding.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kty")]
pub enum Jwk {
    #[serde(rename = "OKP")]
    Okp {
        #[serde(rename = "use")]
        use_field: String,
        alg: String,
        kid: String,
        crv: String,
        /// The 32-byte Ed25519 public key.
        x: String,
    },
    #[serde(rename = "RSA")]
    Rsa {
        #[serde(rename = "use")]
        use_field: String,
        alg: String,
        kid: String,
        /// Modulus, big-endian without leading zeros.
        n: String,
        /// Public exponent, big-endian without leading zeros.
        e: String,
    },
}

impl Jwk {
    /// The key's `kid`.
    pub fn kid(&self) -> &str {
        match self {
            Self::Okp { kid, .. } | Self::Rsa { kid, .. } => kid,
        }
    }
}

/// Lifetime of an access token: short, to limit the exposure of a stolen one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessTokenTtl(u8);

impl AccessTokenTtl {
    /// Allowed range, in minutes.
    pub const MINUTES: core::ops::RangeInclusive<u8> = 1..=60;

    /// The longest lifetime any deployment may configure: a verifier that
    /// does not know the issuer's setting keeps revocations this long.
    pub const MAX: Self = Self(*Self::MINUTES.end());

    /// A TTL of `minutes`, refused outside [`Self::MINUTES`].
    pub fn from_minutes(minutes: u32) -> SidResult<Self> {
        u8::try_from(minutes)
            .ok()
            .filter(|m| Self::MINUTES.contains(m))
            .map(Self)
            .ok_or_else(|| {
                SidError::Validation(format!(
                    "access token lifetime must be 1 to 60 minutes, got {minutes}"
                ))
            })
    }

    /// The lifetime as a duration.
    pub fn duration(self) -> SignedDuration {
        SignedDuration::from_mins(i64::from(self.0))
    }
}

impl Default for AccessTokenTtl {
    /// Five minutes.
    fn default() -> Self {
        Self(5)
    }
}

/// A new Ed25519 key for [`JwtService::new`]: the private half as PKCS#8
/// PEM (RFC 8410 §7), the public half as SPKI PEM (RFC 8410 §4).
pub fn generate_signing_key_pem() -> SidResult<(zeroize::Zeroizing<String>, String)> {
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use rand::TryRng;

    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand::rngs::SysRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|e| SidError::Internal(format!("operating system random source: {e}")))?;
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let private = signing
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| SidError::Internal(format!("encoding the signing key: {e}")))?;
    let public = signing
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| SidError::Internal(format!("encoding the verifying key: {e}")))?;
    Ok((private, public))
}

impl JwtService {
    /// Create a new JWT service from an Ed25519 private key in PEM format.
    ///
    /// Default TTLs: access_token = [`AccessTokenTtl::default`], id_token = 1 hour.
    /// Use `with_access_token_ttl` / `with_id_token_ttl` to override.
    pub fn new(private_key_pem: &[u8], public_key_pem: &[u8], issuer: String) -> SidResult<Self> {
        let encoding_key = EncodingKey::from_ed_pem(private_key_pem)
            .map_err(|e| SidError::Internal(format!("Invalid Ed25519 private key: {}", e)))?;
        let decoding_key = DecodingKey::from_ed_pem(public_key_pem)
            .map_err(|e| SidError::Internal(format!("Invalid Ed25519 public key: {}", e)))?;

        let public_key_bytes = extract_ed25519_pubkey(public_key_pem)?;
        let key_id = compute_key_thumbprint(&public_key_bytes);
        let verifier = std::sync::Arc::new(TokenVerifier::new(public_key_pem, issuer.clone())?);

        Ok(Self {
            encoding_key,
            verifier,
            decoding_key,
            issuer,
            issuance: TokenIssuance::default(),
            key_id,
            public_key_bytes,
        })
    }

    /// The lifetimes this installation's tokens are issued with, and the
    /// issuance of tokens a registered issuer signs.
    pub fn issuance(&self) -> &TokenIssuance {
        &self.issuance
    }

    /// Accept the account integration's API tokens beside the installation's
    /// own, verified by `account`.
    pub fn with_account_api(
        mut self,
        account: std::sync::Arc<crate::account_api::AccountApiVerifier>,
    ) -> Self {
        // Copied only when the verifier is already shared.
        std::sync::Arc::make_mut(&mut self.verifier).account = Some(account);
        self
    }

    /// Set the access token TTL.
    pub fn with_access_token_ttl(mut self, ttl: AccessTokenTtl) -> Self {
        self.issuance = self.issuance.with_access_token_ttl(ttl);
        self
    }

    /// Set ID token TTL (default: 1 hour).
    pub fn with_id_token_ttl(mut self, ttl: SignedDuration) -> Self {
        self.issuance = self.issuance.with_id_token_ttl(ttl);
        self
    }

    /// Issue an access token JWT.
    ///
    /// When `dpop_binding` is provided, the token includes a `cnf.jkt` claim
    /// binding it to the client's DPoP key (RFC 9449).
    ///
    /// When `custom_claims` is provided, they are added to the payload. They
    /// are attributes whose origin is established
    /// ([`crate::claim_mapping::AddedClaims`]), so none names a field the
    /// issuer owns.
    /// `roles` are the account's token roles ([`crate::account_roles`]).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_access_token(
        &self,
        sub: &str,
        pid: Option<&str>,
        roles: &[String],
        session: &Session,
        scopes: &[String],
        dpop_binding: Option<&DPopBinding>,
        custom_claims: Option<&crate::claim_mapping::AddedClaims>,
    ) -> SidResult<String> {
        self.issuance.access_token_signed_by(
            self,
            TokenAudience::Installation,
            sub,
            pid,
            roles,
            session,
            scopes,
            dpop_binding,
            custom_claims,
        )
    }

    /// Reissue an access token with updated session state (after step-up elevation).
    ///
    /// Preserves sub, pid, scope, roles, cnf, act from the original claims.
    /// Updates acr, amr, iat, exp, jti from the elevated session.
    pub fn reissue_elevated_token(
        &self,
        original: &AccessTokenClaims,
        session: &Session,
    ) -> SidResult<String> {
        let now = Timestamp::now();
        let (acr, exp) = token_assurance(session, now, now + self.issuance.access_token_ttl);

        let claims = AccessTokenClaims {
            sub: original.sub.clone(),
            pid: original.pid.clone(),
            iss: self.issuer.clone(),
            aud: vec![self.issuer.clone()],
            client_id: None,
            exp: exp.as_second(),
            iat: now.as_second(),
            auth_time: session.authenticated_at.as_second(),
            acr: acr.acr_value().to_string(),
            scope: original.scope.clone(),
            roles: original.roles.clone(),
            amr: session.amr.clone(),
            sid: session.id.to_string(),
            jti: uuid::Uuid::now_v7().to_string(),
            cnf: original.cnf.clone(),
            act: original.act.clone(),
            // The installation's own token: no resource credential kind.
            credential_kind: None,
        };

        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.key_id.clone());

        encode(&header, &claims, &self.encoding_key)
            .map_err(|e| SidError::Internal(format!("JWT encoding failed: {}", e)))
    }

    /// Validate an access token JWT and return its claims.
    pub fn validate_access_token(&self, token: &str) -> SidResult<AccessTokenClaims> {
        self.verifier.validate_access_token(token)
    }

    /// The verify-only half of this service, for components that accept tokens.
    pub fn verifier(&self) -> &TokenVerifier {
        &self.verifier
    }

    /// The verifier, for a service that only accepts tokens.
    pub fn shared_verifier(&self) -> std::sync::Arc<TokenVerifier> {
        self.verifier.clone()
    }

    /// Issue an OIDC ID token.
    pub fn issue_id_token(
        &self,
        sub: &str,
        session: &Session,
        client_id: &str,
        nonce: Option<&str>,
    ) -> SidResult<String> {
        self.issuance.id_token_signed_by(
            self,
            IdTokenRecipient {
                client_id,
                algorithm: SigningAlgorithm::EdDSA,
            },
            sub,
            session,
            nonce,
            crate::oauth2::IdTokenSource::default(),
        )
    }
}

/// The lifetimes an installation issues its tokens with, and the issuance of
/// tokens a registered issuer signs: the claims and lifetimes are decided
/// here, the `iss` and the key are the signer's. Needs no key of its own, so
/// a composition that signs only through its registered issuers holds it
/// without an installation bearer key.
#[derive(Debug, Clone, Copy)]
pub struct TokenIssuance {
    access_token_ttl: SignedDuration,
    id_token_ttl: SignedDuration,
}

impl Default for TokenIssuance {
    /// The default lifetimes: [`AccessTokenTtl::default`] and one hour.
    fn default() -> Self {
        Self {
            access_token_ttl: AccessTokenTtl::default().duration(),
            id_token_ttl: SignedDuration::from_hours(1),
        }
    }
}

impl TokenIssuance {
    /// Set the access token TTL.
    pub fn with_access_token_ttl(mut self, ttl: AccessTokenTtl) -> Self {
        self.access_token_ttl = ttl.duration();
        self
    }

    /// Set ID token TTL (default: 1 hour).
    pub fn with_id_token_ttl(mut self, ttl: SignedDuration) -> Self {
        self.id_token_ttl = ttl;
        self
    }

    /// Get access token TTL in seconds.
    pub fn access_token_ttl_secs(&self) -> i64 {
        self.access_token_ttl.as_secs()
    }

    /// An access token issued by `signer` (its `iss` and key) to `audience`
    /// with these lifetimes; otherwise as [`JwtService::issue_access_token`].
    /// `roles` are the authenticated account's, whatever its type; the
    /// session supplies the authentication evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn access_token_signed_by<S: TokenSigner, O>(
        &self,
        signer: &S,
        audience: TokenAudience<'_>,
        sub: &str,
        pid: Option<&str>,
        roles: &[String],
        session: &Session<O>,
        scopes: &[String],
        dpop_binding: Option<&DPopBinding>,
        custom_claims: Option<&crate::claim_mapping::AddedClaims>,
    ) -> SidResult<String> {
        let now = Timestamp::now();
        let (acr, exp) = token_assurance(session, now, now + self.access_token_ttl);
        let iss = signer.iss().to_owned();
        let (aud, client_id, typ, credential_kind) = match audience {
            TokenAudience::Installation => (iss.clone(), None, None, None),
            TokenAudience::Resource {
                indicator,
                client_id,
                grant,
            } => (
                indicator.to_owned(),
                Some(client_id.to_owned()),
                Some(ACCESS_TOKEN_TYP),
                Some(grant.into()),
            ),
        };

        let claims = AccessTokenClaims {
            sub: sub.to_string(),
            pid: pid.map(|p| p.to_string()),
            aud: vec![aud],
            client_id,
            iss,
            exp: exp.as_second(),
            iat: now.as_second(),
            auth_time: session.authenticated_at.as_second(),
            acr: acr.acr_value().to_string(),
            scope: scopes.join(" "),
            roles: roles.join(" "),
            amr: session.amr.clone(),
            sid: session.id.to_string(),
            jti: uuid::Uuid::now_v7().to_string(),
            cnf: dpop_binding.map(|b| CnfClaim { jkt: b.jkt.clone() }),
            act: None,
            credential_kind,
        };

        // Enrichment is additive. The added attributes arrive with their
        // origin established (`AddedClaims`): none names a field the issuer
        // owns, whether or not this token carries it. One that is already in
        // the payload all the same fails the issuance: nothing is replaced,
        // nothing dropped and nothing signed.
        if let Some(custom) = custom_claims
            && !custom.is_empty()
        {
            let mut payload = serde_json::to_value(&claims)
                .map_err(|e| SidError::Internal(format!("Claims serialization failed: {}", e)))?;
            if let serde_json::Value::Object(ref mut map) = payload {
                for (k, v) in custom.iter() {
                    if map.insert(k.clone(), v.clone()).is_some() {
                        return Err(
                            sid_core::models::claim_mapping::ClaimContractError::Duplicate {
                                target: k.clone(),
                            }
                            .into(),
                        );
                    }
                }
            }
            return signer.sign_claims(typ, &payload);
        }

        signer.sign_claims(typ, &claims)
    }

    /// An access token for a client acting for itself (OAuth client
    /// credentials, RFC 6749 §4.4) signed by `signer`: an `at+jwt` for one
    /// resource (RFC 9068 §2.2) naming the client's own principal and the
    /// credential it authenticated with, which the resource checks again on
    /// every request. It carries no ProfileId, roles or human authentication.
    pub fn client_access_token_signed_by<S: TokenSigner>(
        &self,
        signer: &S,
        grant: &ClientGrant<'_>,
    ) -> SidResult<String> {
        let now = Timestamp::now();
        let lifetime = grant
            .max_lifetime
            .map_or(self.access_token_ttl, |cap| cap.min(self.access_token_ttl));
        let claims = AccessTokenClaims {
            sub: grant.subject.to_owned(),
            pid: None,
            aud: vec![grant.resource.to_owned()],
            client_id: Some(grant.client_id.to_owned()),
            iss: signer.iss().to_owned(),
            exp: (now + lifetime).as_second(),
            iat: now.as_second(),
            auth_time: now.as_second(),
            acr: sid_core::models::session::AuthLevel::Basic
                .acr_value()
                .to_string(),
            scope: grant.scopes.join(" "),
            roles: String::new(),
            amr: Vec::new(),
            sid: grant.credential.to_owned(),
            jti: uuid::Uuid::now_v7().to_string(),
            cnf: grant.dpop.map(|b| CnfClaim { jkt: b.jkt.clone() }),
            act: None,
            credential_kind: Some(IssuedCredential::Client),
        };
        signer.sign_claims(Some(ACCESS_TOKEN_TYP), &claims)
    }

    /// An ID token issued by `signer` with these lifetimes; otherwise as
    /// [`JwtService::issue_id_token`]. `source` gives the Binding
    /// presentation of a SID installation's federation return, carried as
    /// given, with the issuing installation's participant certificate
    /// received beside it. It carries the authentication and the subject only: every
    /// flow issuing it also issues an access token, so the claims the scopes
    /// ask for go to UserInfo, from the holder's approved disclosure
    /// (consent-flow.md, OIDC scope requests; OIDC Core 1.0 §5.4).
    pub fn id_token_signed_by<S: TokenSigner, O>(
        &self,
        signer: &S,
        recipient: IdTokenRecipient<'_>,
        sub: &str,
        session: &Session<O>,
        nonce: Option<&str>,
        source: crate::oauth2::IdTokenSource<'_>,
    ) -> SidResult<String> {
        use base64::Engine as _;
        let now = Timestamp::now();
        let exp = now + self.id_token_ttl;
        // Only beside a presentation: alone it answers nothing.
        // The x5c form: the site's certificate first, its issuers after it.
        let binding_issuer_site = source
            .issuer_site
            .filter(|_| source.presentation.is_some())
            .map(|site| {
                std::iter::once(&site.certificate)
                    .chain(&site.chain)
                    .map(|der| base64::engine::general_purpose::STANDARD.encode(der))
                    .collect()
            });

        let claims = IdTokenClaims {
            sub: sub.to_string(),
            iss: signer.iss().to_owned(),
            aud: recipient.client_id.to_string(),
            exp: exp.as_second(),
            iat: now.as_second(),
            auth_time: session.authenticated_at.as_second(),
            acr: session.assurance_at(now).acr_value().to_string(),
            amr: session.amr.clone(),
            sid: Some(session.id.to_string()),
            nonce: nonce.map(String::from),
            email: None,
            name: None,
            preferred_username: None,
            binding_presentation: source.presentation.cloned(),
            binding_issuer_site,
            invitation_confirmation: source
                .invitation_confirmation
                .filter(|_| source.presentation.is_some())
                .cloned(),
        };

        signer.sign_claims_as(recipient.algorithm, None, &claims)
    }
}

/// The client an ID token is for (its `aud`) and the algorithm that client
/// agreed for its ID tokens (OIDC Registration 1.0 §2): always taken
/// together, so a token is never signed in another client's agreement.
#[derive(Debug, Clone, Copy)]
pub struct IdTokenRecipient<'a> {
    pub client_id: &'a str,
    pub algorithm: SigningAlgorithm,
}

impl JwtService {
    /// Get JWK Set for `/.well-known/jwks.json`.
    pub fn jwks(&self) -> JwkSet {
        JwkSet {
            keys: vec![Jwk::Okp {
                use_field: "sig".to_string(),
                alg: "EdDSA".to_string(),
                kid: self.key_id.clone(),
                crv: "Ed25519".to_string(),
                x: URL_SAFE_NO_PAD.encode(&self.public_key_bytes),
            }],
        }
    }

    /// Decode an ID token without expiry validation.
    ///
    /// Used for RP-Initiated Logout: the ID token may be expired, but we
    /// still need to identify the session to kill. Signature IS verified.
    pub fn decode_id_token_unverified(&self, token: &str) -> SidResult<IdTokenClaims> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        // Don't require audience match (RP may have different client_id)
        validation.validate_aud = false;
        // Don't check expiry (token may be expired, but still valid for logout)
        validation.validate_exp = false;
        validation.set_required_spec_claims(&["sub", "iss", "iat"]);

        let token_data: TokenData<IdTokenClaims> =
            decode(token, &self.decoding_key, &validation)
                .map_err(|e| SidError::AuthenticationFailed(format!("Invalid ID token: {}", e)))?;

        Ok(token_data.claims)
    }

    /// Issue an impersonation token (RFC 8693 Token Exchange).
    ///
    /// `sub` = target user (who is being impersonated), `actor_sub` = machine
    /// user client_id (who is acting). The token belongs to `session`, the
    /// impersonation session recorded for the target, so revoking that session
    /// or the target's access ends it; it never outlives the session or
    /// `IMPERSONATION_MAX_LIFETIME_SECONDS`.
    pub fn issue_impersonation_token(
        &self,
        sub: &str,
        session: &Session,
        actor_sub: &str,
        scopes: &[String],
    ) -> SidResult<String> {
        use sid_core::models::machine_user::IMPERSONATION_MAX_LIFETIME_SECONDS;

        let now = Timestamp::now();
        let ttl = SignedDuration::from_secs(i64::from(IMPERSONATION_MAX_LIFETIME_SECONDS));
        let exp = (now + ttl).min(session.expires_at);

        let claims = AccessTokenClaims {
            sub: sub.to_string(),
            pid: Some(sub.to_string()),
            iss: self.issuer.clone(),
            aud: vec![self.issuer.clone()],
            client_id: None,
            exp: exp.as_second(),
            iat: now.as_second(),
            auth_time: now.as_second(),
            acr: "urn:sid:acr:impersonation".to_string(),
            scope: scopes.join(" "),
            roles: String::new(),
            amr: vec!["token_exchange".to_string()],
            sid: session.id.to_string(),
            jti: uuid::Uuid::now_v7().to_string(),
            cnf: None,
            act: Some(ActClaim {
                sub: actor_sub.to_string(),
            }),
            // An installation token, told apart by its acr and actor.
            credential_kind: None,
        };

        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.key_id.clone());

        encode(&header, &claims, &self.encoding_key)
            .map_err(|e| SidError::Internal(format!("JWT encoding failed: {}", e)))
    }

    /// Get the issuer URL.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}

/// A back-channel logout token (OIDC Back-Channel Logout 1.0 §2.4) issued by
/// `signer`: typed `logout+jwt` and short-lived, in the algorithm the
/// recipient client agreed for its ID tokens (§2.6 step 3: it is validated
/// as an ID token is). `sub` is the subject exactly as the client received
/// it in its ID tokens, so the RP can match it.
pub fn logout_token_signed_by<S: TokenSigner>(
    signer: &S,
    sub: &str,
    recipient: IdTokenRecipient<'_>,
    session_id: Option<&str>,
) -> SidResult<String> {
    let now = Timestamp::now();
    let claims = LogoutTokenClaims {
        sub: sub.to_string(),
        iss: signer.iss().to_owned(),
        aud: recipient.client_id.to_string(),
        iat: now.as_second(),
        exp: (now + SignedDuration::from_secs(LOGOUT_TOKEN_TTL_SECS)).as_second(),
        jti: uuid::Uuid::now_v7().to_string(),
        events: serde_json::Value::Object(serde_json::Map::from_iter([(
            BACKCHANNEL_LOGOUT_EVENT.to_owned(),
            serde_json::json!({}),
        )])),
        sid: session_id.map(String::from),
    };
    signer.sign_claims_as(recipient.algorithm, Some("logout+jwt"), &claims)
}

/// The event every logout token carries (Back-Channel Logout 1.0 §2.4).
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// The `iss` a JWT names, read without verifying it: only to choose which
/// verifier checks it.
fn unverified_issuer(token: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Iss {
        iss: String,
    }
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice::<Iss>(&bytes).ok().map(|i| i.iss)
}

/// Whether a JWT's header types it an access token, read without verifying
/// it: `at+jwt` or `application/at+jwt` (RFC 9068 §4), compared
/// case-insensitively as media types are (RFC 2045 §5.1).
fn is_typed_access_token(token: &str) -> bool {
    decode_header(token)
        .ok()
        .and_then(|header| header.typ)
        .is_some_and(|typ| {
            typ.strip_prefix("application/")
                .unwrap_or(&typ)
                .eq_ignore_ascii_case(ACCESS_TOKEN_TYP)
        })
}

/// Extract the 32-byte Ed25519 public key from a PEM-encoded SubjectPublicKeyInfo.
///
/// Ed25519 SPKI structure (DER):
///   SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING { 0x00 || 32-byte-key } }
/// Total DER = 12 byte header + 32 byte key = 44 bytes.
fn extract_ed25519_pubkey(pem: &[u8]) -> SidResult<Vec<u8>> {
    let der = pem_to_der(pem)?;

    // Ed25519 SPKI DER is 44 bytes: 12-byte header + 32-byte public key
    if der.len() < 44 {
        return Err(SidError::Internal(
            "Public key DER too short for Ed25519".to_string(),
        ));
    }

    // The last 32 bytes are the raw Ed25519 public key
    Ok(der[der.len() - 32..].to_vec())
}

/// Convert PEM to DER (strip headers, base64 decode).
fn pem_to_der(pem: &[u8]) -> SidResult<Vec<u8>> {
    let pem_str = std::str::from_utf8(pem)
        .map_err(|e| SidError::Internal(format!("Invalid PEM encoding: {}", e)))?;

    let b64: String = pem_str
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();

    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| SidError::Internal(format!("Invalid PEM base64: {}", e)))
}

/// The assurance a token issued at `now` carries, and its expiry: never past
/// `ttl_end`, the session's end, or the step-up it claims.
fn token_assurance<O>(
    session: &Session<O>,
    now: Timestamp,
    ttl_end: Timestamp,
) -> (sid_core::models::session::AuthLevel, Timestamp) {
    let level = session.assurance_at(now);
    let mut exp = ttl_end.min(session.expires_at);
    if let Some(elevation) = session.elevation
        && elevation.until > now
        && level == elevation.level
    {
        exp = exp.min(elevation.until);
    }
    (level, exp)
}

/// Compute SHA-256 thumbprint of a public key (for `kid`).
fn compute_key_thumbprint(key_bytes: &[u8]) -> String {
    let hash = Sha256::digest(key_bytes);
    URL_SAFE_NO_PAD.encode(hash)
}

#[cfg(test)]
mod tests;
