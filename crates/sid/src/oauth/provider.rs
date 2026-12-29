// SPDX-License-Identifier: AGPL-3.0-only
//! An issuer's public endpoints for its relying parties: OIDC Discovery 1.0
//! and RFC 8414 metadata, the JWK Set (RFC 7517) of the keys that sign its
//! tokens, and UserInfo (OIDC Core 1.0 §5.3). Every answer belongs to the
//! issuer the handle names; there is no issuer-less endpoint and no fallback
//! to another issuer.

use sid_authn::jwt::AccessTokenClaims;
use sid_authn::provider::{
    self, AuthenticatedEndpoint, NoRs256, Presented, Served, UserInfoRefusal, UserInfoSource,
};
use sid_authn::subject::{SubjectRule, subject_stands};
use sid_core::Error as SidError;
use sid_core::models::consent::ReleasedClaim;
use sid_core::models::{OidcIssuer, ProfileId, ResourceId, ResourceIndicator, Session, SessionId};
use sid_proto::sid::v1::{JsonWebKeySet, ProviderMetadata, UserInfo};

use super::OAuth;

/// Why an issuer endpoint is refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// No OIDC issuer has the handle.
    #[error("no OIDC issuer has this handle")]
    IssuerNotFound(String),
    /// UserInfo refused or failed.
    #[error(transparent)]
    UserInfo(#[from] UserInfoRefusal),
    /// The issuer signs no RS256 ID token (the host's provider makes or
    /// signs no RSA key), so it publishes no ordinary OIDC discovery.
    #[error("the issuer signs no RS256 ID token, which OIDC discovery requires")]
    NoRs256,
    #[error("store: {0}")]
    Store(#[from] SidError),
}

/// Client authentication at the token and revocation endpoints: a public
/// client names itself (RFC 7009 §2.1).
const CLIENT_AUTH_METHODS: &[&str] = &[
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
    "none",
];

/// Every endpoint and capability the CE engine serves for its issuers.
const SERVED: Served<'static> = Served {
    grant_types: &[
        "authorization_code",
        "refresh_token",
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:token-exchange",
    ],
    scopes: &["openid", "profile", "email", "offline_access"],
    token_auth_methods: CLIENT_AUTH_METHODS,
    userinfo: true,
    end_session: true,
    // Only an authenticated caller introspects (RFC 7662 §2.1, §4).
    introspection: Some(AuthenticatedEndpoint {
        auth_methods: &[
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
        ],
    }),
    revocation: Some(AuthenticatedEndpoint {
        auth_methods: CLIENT_AUTH_METHODS,
    }),
    device_authorization: true,
    registration: true,
    dpop: true,
    backchannel_logout: true,
};

/// The installation's side of UserInfo at `issuer`: a local Profile's
/// session, access tokens revoked by `jti` or session, and what is released
/// to the token's client while the subject issued stands.
struct LocalSubjects<'a> {
    oauth: &'a OAuth,
    issuer: &'a OidcIssuer,
}

impl LocalSubjects<'_> {
    /// The issuer's own UserInfo resource, the audience of every token
    /// accepted here.
    async fn userinfo_resource(&self) -> Result<Option<ResourceId>, SidError> {
        let endpoint = sid_authn::issuer::userinfo_endpoint(&self.issuer.canonical_url);
        let Ok(indicator) = ResourceIndicator::parse(&endpoint) else {
            return Ok(None);
        };
        Ok(self
            .oauth
            .storage
            .protected_resource_by_indicator(self.issuer.id, &indicator)
            .await?
            .map(|resource| resource.id))
    }
}

#[async_trait::async_trait]
impl UserInfoSource for LocalSubjects<'_> {
    type Owner = ProfileId;

    async fn session(&self, id: SessionId) -> Result<Option<Session<ProfileId>>, SidError> {
        self.oauth.storage.get_session(id).await
    }

    async fn revoked(&self, claims: &AccessTokenClaims) -> Result<bool, String> {
        self.oauth
            .revocation
            .is_revoked(&claims.jti, &claims.sid)
            .await
            .map_err(|e| e.to_string())
    }

    /// What the session's Profile releases to the token's client
    /// ([`OAuth::released_claims`]): by the organization's own use while the
    /// session was authorized on it and the organization still operates the
    /// application, else by the holder's consent. A Profile that no longer
    /// exists, a client no longer registered, or a `sub` this hop no longer
    /// gives the Profile (a released assignment, a removed Binding) has no
    /// subject; nothing is allocated.
    async fn disclosure(
        &self,
        session: &Session<ProfileId>,
        claims: &AccessTokenClaims,
    ) -> Result<Option<Vec<ReleasedClaim>>, SidError> {
        let storage = self.oauth.storage.as_ref();
        let Some(account) = storage.get_profile(session.profile_id).await? else {
            return Ok(None);
        };
        let client_id = claims.client_id.as_deref().unwrap_or_default();
        let Some(client) = storage.get_oauth2_client(client_id).await? else {
            return Ok(None);
        };
        let Ok(recorded) = uuid::Uuid::parse_str(&claims.sub) else {
            return Ok(None);
        };
        let rule = SubjectRule::for_hop(self.issuer, &client, self.oauth.installation_org)?;
        if !subject_stands(storage, &account, &client, rule, recorded).await? {
            return Ok(None);
        }
        let own = match session.own_use {
            Some(own)
                if self
                    .oauth
                    .organization_operates_client(self.issuer, &client)
                    .await? =>
            {
                self.userinfo_resource()
                    .await?
                    .map(|resource| (own, resource))
            }
            _ => None,
        };
        Ok(Some(
            self.oauth
                .released_claims(account.id, client_id, own)
                .await?,
        ))
    }
}

impl OAuth {
    /// The issuer `handle` names.
    pub async fn issuer_by_handle(&self, handle: &str) -> Result<OidcIssuer, ProviderError> {
        self.issuers
            .by_handle(handle)
            .await?
            .ok_or_else(|| ProviderError::IssuerNotFound(handle.to_string()))
    }

    /// The discovery metadata of the issuer `handle` names, listing the ID
    /// token algorithms it signs with. An issuer that signs no RS256 ID token
    /// publishes no ordinary OIDC discovery: OIDC Discovery 1.0 §3 requires
    /// RS256 among them, and listing it unsigned would promise what issuance
    /// then refuses.
    pub async fn provider_metadata(&self, handle: &str) -> Result<ProviderMetadata, ProviderError> {
        let issuer = self.issuer_by_handle(handle).await?;
        let signer = self.issuers.signer(&issuer).await?;
        provider::metadata(&signer, &SERVED).map_err(|NoRs256| ProviderError::NoRs256)
    }

    /// The public keys of the issuer `handle` names, newest generation
    /// first, as the contract lists them; none of them is opened.
    pub async fn jwks(&self, handle: &str) -> Result<JsonWebKeySet, ProviderError> {
        let issuer = self.issuer_by_handle(handle).await?;
        Ok(provider::published_key_set(&self.issuers, &issuer).await?)
    }

    /// UserInfo at the issuer `handle` names, through the shared checks
    /// ([`provider::user_info`]) over this installation's sessions, token
    /// revocation, DPoP proofs and consents.
    pub async fn user_info(
        &self,
        handle: &str,
        presented: Option<Presented<'_>>,
    ) -> Result<UserInfo, ProviderError> {
        let issuer = self.issuer_by_handle(handle).await?;
        let verifier = self.issuers.verifier(&issuer).await?;
        Ok(provider::user_info(
            &LocalSubjects {
                oauth: self,
                issuer: &issuer,
            },
            &verifier,
            Some(&self.dpop),
            presented,
        )
        .await?)
    }
}
