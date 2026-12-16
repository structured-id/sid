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

#[cfg(test)]
mod tests;
