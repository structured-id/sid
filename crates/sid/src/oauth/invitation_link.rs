// SPDX-License-Identifier: AGPL-3.0-only
//! Whether confirming an invitation to the site that sent it would tell that
//! site something new of an account it already knows. The holder decides that
//! apart from the sign-in, and the site learns neither the question nor a
//! refusal.

use std::pin::Pin;

use sid_core::models::{
    BindingScope, OAuth2Client, OidcIssuer, OrgId, ProfileId, RequestedInvitation,
};
use sid_plugin::storage::StorageBackend;
use tracing::warn;

use super::{OAuth, OwnPresentations, authorization};
use crate::account::{DeliveredInvitation, SentTo};
use crate::federation_site::DeliveredInvitations;

/// What confirming the invitation a site's request named takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvitationLink {
    /// There is none to confirm: it was not delivered to this account, or
    /// that cannot be read now. The entry is an ordinary one.
    NotDelivered,
    /// The site learns nothing new by it: the account enters its
    /// organization for the first time, or the invited name or address is
    /// already disclosed there.
    Settled,
    /// The holder decides first.
    Owed(Box<DeliveredInvitation>),
}

/// The organization an account presents itself to.
#[derive(Debug, Clone, Copy)]
pub struct LinkedRecipient<'a> {
    pub organization: OrgId,
    /// What the account's Binding there is kept under.
    pub scope: &'a BindingScope,
}

impl DeliveredInvitations {
    /// What confirming the invitation `requested` by the recipient's `site`
    /// takes of `holder`, whose disclosures `owner` opens from `storage`.
    /// One rule however the holder's presentation reaches that site. What
    /// cannot be read now is not delivered.
    pub async fn link(
        &self,
        (recipient, site): (LinkedRecipient<'_>, uuid::Uuid),
        requested: &RequestedInvitation,
        holder: ProfileId,
        (storage, owner): (&dyn StorageBackend, &dyn OwnPresentations),
    ) -> InvitationLink {
        let read = async {
            let from = (recipient.organization.into_uuid(), site);
            let Some(invitation) = self.invitation(from, requested, holder).await? else {
                return Ok(InvitationLink::NotDelivered);
            };
            let first_entry = storage
                .find_service_binding(holder, recipient.scope)
                .await?
                .is_none();
            if first_entry
                || disclosed_to(recipient, holder, &invitation.sent_to, (storage, owner)).await?
            {
                return Ok(InvitationLink::Settled);
            }
            Ok::<_, sid_core::Error>(InvitationLink::Owed(Box::new(invitation)))
        };
        read.await.unwrap_or_else(|e| {
            warn!(recipient = %recipient.scope, error = %e, "a named invitation is not read");
            InvitationLink::NotDelivered
        })
    }
}

/// Whether the approval `holder` gave `recipient` shares `destination`
/// itself: neither another address of the account, a proxy one included, nor
/// a confirmation without the value does. What cannot be opened now is not
/// known to be shared.
async fn disclosed_to(
    recipient: LinkedRecipient<'_>,
    holder: ProfileId,
    destination: &SentTo,
    (storage, owner): (&dyn StorageBackend, &dyn OwnPresentations),
) -> sid_core::Result<bool> {
    let Some(held) = storage
        .approved_binding_disclosure(holder, recipient.scope)
        .await?
    else {
        return Ok(false);
    };
    let claim = destination.claim();
    let opened = owner
        .held_presentation(holder, recipient.organization, &held, &[claim.to_owned()])
        .await;
    Ok(match opened {
        Ok(opened) => opened.shared.iter().any(|field| {
            field.name == claim
                && core::str::from_utf8(&field.value).is_ok_and(|value| destination.is(value))
        }),
        Err(e) => {
            warn!(error = %e, "the disclosure an inviting site holds is not opened");
            false
        }
    })
}

impl OAuth {
    /// What confirming the invitation `requested` by `client`'s site takes
    /// of `profile`. Boxed: few entries name an invitation, and every entry
    /// would carry the size of this read.
    pub(crate) fn invitation_link<'a>(
        &'a self,
        (client, issuer): (&'a OAuth2Client, &'a OidcIssuer),
        profile: ProfileId,
        requested: &'a RequestedInvitation,
    ) -> Pin<Box<dyn Future<Output = InvitationLink> + Send + 'a>> {
        Box::pin(async move {
            // Only a presentation carries a confirmation.
            let (Some(delivered), Some(owner), Some(admission)) = (
                self.delivered.as_ref(),
                self.evidence_owner(issuer),
                authorization::site_admission(client),
            ) else {
                return InvitationLink::NotDelivered;
            };
            let scope = match sid_authn::subject::binding_scope(client) {
                Ok(scope) => scope,
                Err(e) => {
                    warn!(client_id = %client.client_id, error = %e, "a client without a recipient");
                    return InvitationLink::NotDelivered;
                }
            };
            let recipient = LinkedRecipient {
                organization: issuer.recipient_org,
                scope: &scope,
            };
            delivered
                .link(
                    (recipient, admission.site),
                    requested,
                    profile,
                    (self.storage.as_ref(), owner),
                )
                .await
        })
    }
}
