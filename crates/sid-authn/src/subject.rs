// SPDX-License-Identifier: AGPL-3.0-only
//! Subject resolution: the `sub` an application's tokens carry.
//!
//! The hop decides it, not the client's `subject_type` metadata: which
//! authority issues ([`OidcIssuer`]), which Profile the user selected and how
//! that Profile stands to the recipient application's organization
//! ([`SubjectRule`]).
//!
//! - **Managed Profile**: the recipient's own organization manages the
//!   selected Profile and the issuer is its own authority in base mode; `sub`
//!   is the local ProfileId.
//! - **Organization Binding**: the selected identity is outside the recipient
//!   organization's management; `sub` is the BindingId of the Profile's
//!   stored binding to that organization, an opaque UUIDv7 allocated on the
//!   first visit and unlinkable across organizations. This includes an
//!   installation issuing directly to another organization: the recipient,
//!   not the issuing process, decides.
//!
//! An identity admitted through federation is neither: its local reference
//! record ([`ProfileType::Federated`]) keeps, at the own organization's
//! applications, the opaque subject its trusted issuer named for this
//! installation, and gets no second Binding to another organization.
//!
//! A token carries this subject and no other identifier of the user: moving
//! an application's accounts to another subject is a dedicated continuity
//! flow, never an extra claim in ordinary tokens.
//!
//! Reference: Prudnikov, D. (2026). "Client-Side Verifiable Presentation System
//! with Passkey-Derived Persistent Keys and Pairwise Service Bindings."
//! doi:[10.5281/zenodo.19387768](https://doi.org/10.5281/zenodo.19387768)

use sid_core::models::oidc_issuer::IssuerAuthority;
use sid_core::models::{
    AuditEntry, BindingScope, OAuth2Client, OidcIssuer, OrgId, Profile, ProfileId, ProfileType,
    issued_subject_of,
};
use sid_plugin::storage::StorageBackend;

/// Which subject the selected Profile gets at a recipient application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectRule {
    /// The recipient's organization manages the selected Profile: its local
    /// ProfileId.
    ManagedProfile,
    /// The selected identity is outside the recipient organization's
    /// management: its binding to that organization.
    OrganizationBinding,
}

impl SubjectRule {
    /// The rule of the hop from `issuer` to `client`, for a Profile the
    /// organization `managing` manages (the installation's own). A client
    /// that is not a recipient of the issuer has no rule: the association is
    /// never guessed.
    pub fn for_hop(
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        managing: OrgId,
    ) -> sid_core::Result<Self> {
        if client.org_id != Some(issuer.recipient_org) {
            return Err(sid_core::Error::Validation(format!(
                "client {} is not a recipient of issuer {}",
                client.client_id, issuer.canonical_url
            )));
        }
        Ok(Self::for_resource(issuer, managing))
    }

    /// The rule of the hop from `issuer` to one of its registered resources,
    /// which belong to its recipient organization: the same as for that
    /// organization's clients.
    ///
    /// The installation's issuer for its own organization serves the
    /// organization that manages the Profile, so its applications get the
    /// ProfileId; CE has no opt-in for internal application isolation. Its
    /// issuer for another organization serves a foreign recipient: issuing
    /// locally does not make that recipient internal, and it gets the
    /// Profile's Binding to it.
    pub fn for_resource(issuer: &OidcIssuer, managing: OrgId) -> Self {
        match issuer.authority {
            IssuerAuthority::Local if issuer.recipient_org == managing => Self::ManagedProfile,
            IssuerAuthority::Local => Self::OrganizationBinding,
        }
    }
}

/// Resolve the `sub` a token for `client` carries for `profile` under `rule`,
/// allocating the Profile's binding to the client's organization on its first
/// visit. A received identity at another organization has none.
pub async fn resolve_subject(
    storage: &dyn StorageBackend,
    profile: &Profile,
    client: &OAuth2Client,
    rule: SubjectRule,
) -> sid_core::Result<String> {
    if profile.profile_type == ProfileType::Federated {
        if rule == SubjectRule::OrganizationBinding {
            return Err(no_second_binding(profile.id, client));
        }
        return received_identity_subject(storage, profile.id)
            .await?
            .ok_or_else(|| {
                sid_core::Error::Validation(format!(
                    "received identity {} owns no issued subject",
                    profile.id
                ))
            });
    }
    match rule {
        SubjectRule::ManagedProfile => Ok(profile.id.to_string()),
        SubjectRule::OrganizationBinding => {
            let binding = storage
                .service_binding(
                    profile.id,
                    &binding_scope(client)?,
                    // The first sign-in to an organization's service owes it.
                    sid_core::models::MutationContext::from(AuditEntry::user(
                        profile.id.to_string(),
                        "service_binding.allocate",
                        client.client_id.clone(),
                    ))
                    .for_purpose(sid_core::models::MutationPurpose::SignIn),
                )
                .await?;
            Ok(binding.binding_id.to_string())
        }
    }
}

/// The `sub` `client` already received for `profile` under `rule`, without
/// allocating: `None` for an organization the Profile never visited, and for
/// another organization than its own when `profile` is a received identity.
pub async fn known_subject(
    storage: &dyn StorageBackend,
    profile: &Profile,
    client: &OAuth2Client,
    rule: SubjectRule,
) -> sid_core::Result<Option<String>> {
    if profile.profile_type == ProfileType::Federated {
        if rule == SubjectRule::OrganizationBinding {
            return Ok(None);
        }
        return received_identity_subject(storage, profile.id).await;
    }
    match rule {
        SubjectRule::ManagedProfile => Ok(Some(profile.id.to_string())),
        SubjectRule::OrganizationBinding => Ok(storage
            .find_service_binding(profile.id, &binding_scope(client)?)
            .await?
            .map(|binding| binding.binding_id.to_string())),
    }
}

/// Whether `recorded`, the `sub` a session's tokens were issued, is still the
/// subject `rule` gives `profile` at `client`. Nothing is allocated: a
/// binding that is gone, or another one in its place, ends what was issued
/// under it and is never made anew for an old grant.
pub async fn subject_stands(
    storage: &dyn StorageBackend,
    profile: &Profile,
    client: &OAuth2Client,
    rule: SubjectRule,
    recorded: uuid::Uuid,
) -> sid_core::Result<bool> {
    Ok(known_subject(storage, profile, client, rule)
        .await?
        .is_some_and(|known| known == recorded.to_string()))
}

/// The subject the received identity whose reference record is `profile_id`
/// gets at the own organization: the one its trusted issuer named for this
/// installation, read from the federated assignment routing to the record,
/// and only while the issued-subject index names the record its owner. A
/// record whose assignment was released, or whose subject another account
/// owns, has none.
async fn received_identity_subject(
    storage: &dyn StorageBackend,
    profile_id: ProfileId,
) -> sid_core::Result<Option<String>> {
    let Some(subject) = storage
        .get_principals_by_profile(profile_id)
        .await?
        .iter()
        .filter(|p| p.assigned_profile_id == Some(profile_id))
        .find_map(|p| issued_subject_of(p.principal_type, &p.value))
    else {
        return Ok(None);
    };
    Ok(
        (storage.issued_subject_owner(subject).await? == Some(profile_id))
            .then(|| subject.to_string()),
    )
}

fn no_second_binding(profile_id: ProfileId, client: &OAuth2Client) -> sid_core::Error {
    sid_core::Error::Validation(format!(
        "received identity {profile_id} gets no Binding to the organization of client {}",
        client.client_id
    ))
}

/// The scope of a client's organization bindings: its organization, so every
/// client of one organization, in any project, sees the same subject
/// whatever its domains, never split by a user's department or group. A
/// client in no
/// organization has none: the scope is never inferred from a host or the
/// client id, which a registrant chooses.
pub fn binding_scope(client: &OAuth2Client) -> sid_core::Result<BindingScope> {
    let org_id = client.org_id.ok_or_else(|| {
        sid_core::Error::Validation(format!(
            "client {} belongs to no organization",
            client.client_id
        ))
    })?;
    BindingScope::try_from(org_id.to_string())
        .map_err(|e| sid_core::Error::Validation(format!("client {}: {e}", client.client_id)))
}

#[cfg(test)]
mod tests;
