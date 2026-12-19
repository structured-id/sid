// SPDX-License-Identifier: AGPL-3.0-only
//! A registered client as every composition shows it: its registered
//! metadata under its issuer, read by management and by the client
//! information response (RFC 7591 §3.2.1, RFC 7592 §3). Which clients a
//! composition admits and how it stores them stay with it.

use sid_core::models::claim_mapping::{ClaimMapping, ClaimTransform};
use sid_core::models::{
    ApplicationType, ClaimLevel, ClaimRequest, ClaimSubscription, ClaimType, DpopMode,
    OAuth2Client, SigningAlgorithm, SubjectType, TokenEndpointAuthMethod,
};
use sid_proto::sid::v1 as proto;
use sid_proto::sid::v1::common;
use sid_proto::time::to_proto as to_timestamp;

pub fn application_type_to_proto(kind: ApplicationType) -> proto::ApplicationType {
    match kind {
        ApplicationType::Web => proto::ApplicationType::Web,
        ApplicationType::Native => proto::ApplicationType::Native,
        ApplicationType::Api => proto::ApplicationType::Api,
        ApplicationType::Spa => proto::ApplicationType::Spa,
    }
}

fn auth_method_to_proto(method: TokenEndpointAuthMethod) -> proto::TokenEndpointAuthMethod {
    match method {
        TokenEndpointAuthMethod::ClientSecretPost => {
            proto::TokenEndpointAuthMethod::ClientSecretPost
        }
        TokenEndpointAuthMethod::ClientSecretBasic => {
            proto::TokenEndpointAuthMethod::ClientSecretBasic
        }
        TokenEndpointAuthMethod::None => proto::TokenEndpointAuthMethod::None,
        TokenEndpointAuthMethod::PrivateKeyJwt => proto::TokenEndpointAuthMethod::PrivateKeyJwt,
    }
}

/// The wire form of a claim's request level.
pub fn level_to_wire(level: ClaimLevel) -> common::ClaimRequestLevel {
    match level {
        ClaimLevel::Required => common::ClaimRequestLevel::Required,
        ClaimLevel::Demanded => common::ClaimRequestLevel::Demanded,
        ClaimLevel::Optional => common::ClaimRequestLevel::Optional,
    }
}

/// The wire form of a client's claim request.
pub fn claim_request_to_wire(request: &ClaimRequest) -> common::ClaimRequest {
    common::ClaimRequest {
        name: request.claim_name.clone(),
        level: level_to_wire(request.level).into(),
        subscription: match request.subscription {
            ClaimSubscription::Required => common::ClaimSubscription::Required,
            ClaimSubscription::Preferred => common::ClaimSubscription::Preferred,
            ClaimSubscription::None => common::ClaimSubscription::None,
        }
        .into(),
        r#type: match request.claim_type {
            ClaimType::Data => common::ClaimType::Data,
            ClaimType::Attestation => common::ClaimType::Attestation,
        }
        .into(),
        justification: request.justification.clone(),
        requires_verification: request.requires_verification,
    }
}

/// The wire form of a stored claim mapping.
pub fn claim_mapping_to_wire(mapping: &ClaimMapping) -> common::ClaimMapping {
    use common::claim_transform::Kind;
    common::ClaimMapping {
        source: mapping.source.clone(),
        target: mapping.target.clone(),
        transform: mapping
            .transform
            .as_ref()
            .map(|transform| common::ClaimTransform {
                kind: Some(match transform {
                    ClaimTransform::Uppercase => Kind::Uppercase(()),
                    ClaimTransform::Lowercase => Kind::Lowercase(()),
                    ClaimTransform::NamesOnly => Kind::NamesOnly(()),
                    ClaimTransform::IdsOnly => Kind::IdsOnly(()),
                    ClaimTransform::Flatten => Kind::Flatten(()),
                    ClaimTransform::Prefix(prefix) => Kind::Prefix(prefix.clone()),
                    ClaimTransform::Join(separator) => Kind::Join(separator.clone()),
                }),
            }),
        when: mapping.condition.clone(),
    }
}

/// An `id_token_signed_response_alg` outside the algorithms SID signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("id_token_signed_response_alg is not supported. Supported values: 'RS256', 'EdDSA'.")]
pub struct UnsupportedIdTokenAlgorithm;

/// The ID token algorithm a registration or update asks for in its wire
/// form (OIDC Registration 1.0 §2 `id_token_signed_response_alg`):
/// unspecified is that section's default, RS256; a value outside the enum
/// is refused, never read as the default.
pub fn requested_id_token_algorithm(
    wire: i32,
) -> Result<SigningAlgorithm, UnsupportedIdTokenAlgorithm> {
    match proto::IdTokenSigningAlgorithm::try_from(wire) {
        Ok(proto::IdTokenSigningAlgorithm::Unspecified | proto::IdTokenSigningAlgorithm::Rs256) => {
            Ok(SigningAlgorithm::Rs256)
        }
        Ok(proto::IdTokenSigningAlgorithm::Eddsa) => Ok(SigningAlgorithm::EdDSA),
        Err(_) => Err(UnsupportedIdTokenAlgorithm),
    }
}

/// The issuer signs no ID token in the algorithm the client agreed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the issuer signs no ID token with {}", .0.as_str())]
pub struct UnsignedIdTokenAlgorithm(pub SigningAlgorithm);

/// Whether `issuer` signs the ID tokens `client` agreed to (OIDC Registration
/// 1.0 §2): a client never issued an ID token, one not allowed `openid`,
/// agrees nothing that needs a key; otherwise the issuer must hold an
/// Active key of that algorithm its provider signs with. No other algorithm
/// stands in. Client authentication algorithms are a separate decision.
pub async fn id_token_agreement(
    registry: &crate::issuer::IssuerRegistry,
    issuer: &sid_core::models::OidcIssuer,
    client: &OAuth2Client,
) -> sid_core::Result<Result<(), UnsignedIdTokenAlgorithm>> {
    let algorithm = client.id_token_signed_response_alg;
    if !client.receives_id_tokens() || registry.signer(issuer).await?.signs(algorithm) {
        return Ok(Ok(()));
    }
    Ok(Err(UnsignedIdTokenAlgorithm(algorithm)))
}

/// The client `c`, registered under `issuer`, with its registered metadata
/// as stored: the ID token algorithm agreed at registration among them.
pub fn client_view(c: &OAuth2Client, issuer: &str) -> proto::OAuthClient {
    proto::OAuthClient {
        client_id: c.client_id.clone(),
        application_id: Some(c.application_id.into()),
        project_id: Some(c.project_id.into()),
        name: c.client_name.clone(),
        r#type: application_type_to_proto(c.application_type).into(),
        redirect_uris: c.redirect_uris.clone(),
        allowed_scopes: c.allowed_scopes.clone(),
        grant_types: c.grant_types.clone(),
        active: c.active,
        created_at: Some(to_timestamp(c.created_at)),
        token_endpoint_auth_method: auth_method_to_proto(c.token_endpoint_auth_method).into(),
        response_types: c.response_types.clone(),
        subject_type: match c.subject_type {
            SubjectType::Pairwise => proto::SubjectType::Pairwise,
            SubjectType::Public => proto::SubjectType::Public,
        }
        .into(),
        sector_identifier_uri: c.sector_identifier_uri.clone(),
        contacts: c.contacts.clone(),
        client_id_issued_at: Some(to_timestamp(c.client_id_issued_at)),
        client_secret_expires_at: c.client_secret_expires_at.map(to_timestamp),
        dynamically_registered: c.registration_iat.is_some(),
        org_id: c.org_id.map(Into::into),
        issuer: issuer.to_owned(),
        default_resource_id: c.default_resource.map(Into::into),
        revision: c.revision,
        jwks: c.jwks.as_ref().map(sid_core::models::ClientKeySet::to_json),
        post_logout_redirect_uris: c.post_logout_redirect_uris.clone(),
        claim_requests: c.claim_requests.iter().map(claim_request_to_wire).collect(),
        // The issuer's settings as stored, and the boolean in effect, which
        // does not tell whether the issuer or the client requires the proof.
        dpop: Some(proto::DpopSettings {
            mode: match c.dpop.mode {
                DpopMode::Off => proto::DpopMode::Off,
                DpopMode::Accepted => proto::DpopMode::Accepted,
                DpopMode::Required => proto::DpopMode::Required,
            }
            .into(),
            proof_max_age_seconds: c.dpop.proof_max_age.map(|age| age.seconds()),
        }),
        dpop_bound_access_tokens: c.dpop.bound_access_tokens(),
        claim_mappings: c.claim_mappings.iter().map(claim_mapping_to_wire).collect(),
        backchannel_logout_retries: c.backchannel_logout_retries.get(),
        backchannel_logout_uri: c.backchannel_logout_uri.clone(),
        backchannel_logout_session_required: c.backchannel_logout_session_required,
        id_token_signed_response_alg: match c.id_token_signed_response_alg {
            SigningAlgorithm::Rs256 => proto::IdTokenSigningAlgorithm::Rs256,
            SigningAlgorithm::EdDSA => proto::IdTokenSigningAlgorithm::Eddsa,
        }
        .into(),
    }
}

/// `client` when `presented` is its registration access token (RFC 7592
/// §3): a client created by dynamic registration whose stored token hash is
/// that of `presented`, compared in constant time. An unknown client, one an
/// administrator created and a wrong token are all none, so the answer does
/// not tell which clients exist (RFC 7592 §2.1). Where to look the client
/// up, and which issuer or record it must belong to, stays the caller's.
pub fn verify_registration_access_token(
    client: Option<OAuth2Client>,
    presented: &str,
) -> Option<VerifiedRegistration> {
    use sha2::Digest as _;
    let presented = sha2::Sha256::digest(presented.as_bytes());
    client
        .filter(|client| client.registration_iat.is_some())
        .filter(|client| {
            client
                .registration_access_token_hash
                .as_ref()
                .is_some_and(|stored| {
                    subtle::ConstantTimeEq::ct_eq(stored.as_slice(), presented.as_slice()).into()
                })
        })
        .map(VerifiedRegistration)
}

/// A registration its registration access token was verified to manage:
/// made only by [`verify_registration_access_token`], so an update is
/// admitted ([`Self::admit_update`]) only after that check, for that same
/// client.
#[derive(Debug, Clone)]
pub struct VerifiedRegistration(OAuth2Client);

impl VerifiedRegistration {
    /// The managed client as stored.
    pub fn client(&self) -> &OAuth2Client {
        &self.0
    }

    /// The managed client, for the caller's own record and commit.
    pub fn into_client(self) -> OAuth2Client {
        self.0
    }
}

/// Why a registration access token holder's update is refused as metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UpdateRefusal {
    /// The body names another client than the one being updated.
    #[error("the body must name the client being updated in client_id")]
    OtherClient,
    /// A secret sent back is not the issued one.
    #[error("client_secret does not match the issued secret")]
    SecretMismatch,
}

/// The client IDs an update request carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateClientId<'a> {
    /// One ID (`UpdateRegisteredClientRequest`): it is both the address
    /// and the client the update is of.
    SingleId,
    /// The address and a separate `client_id` in the registration metadata
    /// (`RegistrationRequest`, RFC 7592 §2.2), `None` when the metadata left
    /// that required ID out. Absence is never filled in from the address.
    SeparateMetadataId(Option<&'a str>),
}

impl VerifiedRegistration {
    /// This client's update admitted as RFC 7592 §2.2 has it, access being
    /// verified already: a separate metadata ID names this client, and a
    /// client secret sent back is the issued one. Both are metadata refusals
    /// that change nothing.
    pub fn admit_update(
        &self,
        client_id: UpdateClientId<'_>,
        sent_secret: Option<&secrecy::SecretString>,
    ) -> Result<(), UpdateRefusal> {
        let managed = &self.0;
        if let UpdateClientId::SeparateMetadataId(named) = client_id
            && named != Some(managed.client_id.as_str())
        {
            return Err(UpdateRefusal::OtherClient);
        }
        if let Some(secret) = sent_secret
            && !crate::oauth2::OAuth2Server::client_secret_matches(managed, secret)
        {
            return Err(UpdateRefusal::SecretMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
