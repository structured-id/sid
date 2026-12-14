// SPDX-License-Identifier: AGPL-3.0-only
//! The transport of a site's registration invitations to the platform this
//! build was made for: `POST {platform}/api/v1/federation/registration-invitations`
//! (`sid.v1.federation.RegistrationInvitationService.AdmitRegistrationInvitation`,
//! its proto3 JSON mapping).
//!
//! It follows no redirect and bounds the time of an answer. An admission's
//! address must be the platform's own, over https: the site sends its
//! visitor nowhere else.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sid_plugin::registration_invitation::{InvitationError, InvitationTransport};

use super::site_admission::{MAX_ERROR_BODY, refusal_reason};
use super::{CONNECT_TIMEOUT, PublicationError, TIMEOUT, build_platform};

/// Where below the platform's origin invitations are handed over.
const ADMIT_PATH: &str = "/v1/federation/registration-invitations";

/// The platform this build names, taking invitations.
pub struct PlatformInvitations {
    client: reqwest::Client,
    platform: url::Url,
    endpoint: url::Url,
}

impl PlatformInvitations {
    /// The platform this build was made for; `None` for a build made for
    /// none, which invites nobody.
    pub fn of_build() -> Result<Option<Self>, PublicationError> {
        build_platform()?.map(Self::at).transpose()
    }

    /// The platform whose public origin is `platform`.
    pub fn at(platform: url::Url) -> Result<Self, PublicationError> {
        let endpoint = endpoint_of(&platform)?;
        let client = sid_plugin::client_builder()
            .map_err(|e| PublicationError::Client(e.to_string()))?
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TIMEOUT)
            .build()
            .map_err(|e| PublicationError::Client(e.to_string()))?;
        Ok(Self {
            client,
            platform,
            endpoint,
        })
    }
}

/// Where the platform at the public origin `platform` takes invitations:
/// its public API route, `https` only.
fn endpoint_of(platform: &url::Url) -> Result<url::Url, PublicationError> {
    let endpoint = platform
        .join(&format!("{}{ADMIT_PATH}", crate::route::API_MOUNT))
        .map_err(|_| PublicationError::NotHttps)?;
    if endpoint.scheme() != "https" {
        return Err(PublicationError::NotHttps);
    }
    Ok(endpoint)
}

/// How the answer of `status` with `body` from the platform at `platform`
/// reads: the address to send the visitor to, on the platform's own origin.
fn answer(
    platform: &url::Url,
    status: reqwest::StatusCode,
    body: &[u8],
) -> Result<url::Url, InvitationError> {
    if status.is_success() {
        let address = serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|answer| {
                answer
                    .get("continueAt")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|text| url::Url::parse(text).ok())
            })
            .ok_or_else(|| InvitationError::Unavailable("an answer without its address".into()))?;
        // Only the platform's own https origin: an answer naming another
        // sends the visitor nowhere.
        if address.scheme() != "https" || address.origin() != platform.origin() {
            return Err(InvitationError::Refused(
                "the answer names an address outside the platform".into(),
            ));
        }
        return Ok(address);
    }
    let described = format!(
        "{} {}",
        status.as_u16(),
        refusal_reason(body)
            .as_deref()
            .unwrap_or("without a reason")
    );
    // A platform that does not answer, is overloaded or does not serve the
    // route yet may be asked again; a refusal of the invitation is final.
    if status.is_server_error()
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::NOT_FOUND
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
    {
        Err(InvitationError::Unavailable(described))
    } else {
        Err(InvitationError::Refused(described))
    }
}

#[async_trait::async_trait]
impl InvitationTransport for PlatformInvitations {
    async fn admit(&self, invitation: &[u8]) -> Result<url::Url, InvitationError> {
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .json(&serde_json::json!({ "invitation": STANDARD.encode(invitation) }))
            .send()
            .await
            .map_err(|e| InvitationError::Unavailable(e.to_string()))?;
        let status = response.status();
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| InvitationError::Unavailable(e.to_string()))?
        {
            if body.len() + chunk.len() > MAX_ERROR_BODY {
                break;
            }
            body.extend_from_slice(&chunk);
        }
        answer(&self.platform, status, &body)
    }
}

#[cfg(test)]
mod tests;
