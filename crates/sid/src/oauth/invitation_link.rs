// SPDX-License-Identifier: AGPL-3.0-only
//! Whether confirming an invitation to the site that sent it would tell that
//! site something new of an account it already knows (infra/notifications.md,
//! proof and consent before linking). The holder decides that apart from the
//! sign-in, and the site learns neither the question nor a refusal.

use std::pin::Pin;

use sid_core::models::{OAuth2Client, OidcIssuer, ProfileId, RequestedInvitation};
use tracing::warn;

use super::{OAuth, authorization};
use crate::account::{DeliveredInvitation, SentTo};

/// What confirming the invitation a site's request named takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InvitationLink {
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

impl OAuth {
    /// What confirming the invitation `requested` by `client`'s site takes
    /// of `profile`. Boxed: few entries name an invitation, and every entry
    /// would carry the size of this read.
    pub(crate) fn invitation_link<'a>(
        &'a self,
        recipient: (&'a OAuth2Client, &'a OidcIssuer),
        profile: ProfileId,
        requested: &'a RequestedInvitation,
    ) -> Pin<Box<dyn Future<Output = InvitationLink> + Send + 'a>> {
        Box::pin(self.read_invitation_link(recipient, profile, requested))
    }

    async fn read_invitation_link(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        requested: &RequestedInvitation,
    ) -> InvitationLink {
        // Only a presentation carries a confirmation.
        let (Some(delivered), Some(_), Some(admission)) = (
            self.delivered.as_ref(),
            self.evidence_owner(issuer),
            authorization::site_admission(client),
        ) else {
            return InvitationLink::NotDelivered;
        };
        let read = async {
            let from = (admission.recipient_org, admission.site);
            let Some(invitation) = delivered.invitation(from, requested, profile).await? else {
                return Ok(InvitationLink::NotDelivered);
            };
            let recipient = sid_authn::subject::binding_scope(client)?;
            let first_entry = self
                .storage
                .find_service_binding(profile, &recipient)
                .await?
                .is_none();
            if first_entry
                || self
                    .disclosed_to((client, issuer), profile, &invitation.sent_to)
                    .await?
            {
                return Ok(InvitationLink::Settled);
            }
            Ok::<_, sid_core::Error>(InvitationLink::Owed(Box::new(invitation)))
        };
        read.await.unwrap_or_else(|e| {
            warn!(client_id = %client.client_id, error = %e, "a named invitation is not read");
            InvitationLink::NotDelivered
        })
    }

    /// Whether the approval `profile` holds for the organization of `client`
    /// shares `destination` itself: neither another address of the account,
    /// a proxy one included, nor a confirmation without the value does. What
    /// cannot be opened now is not known to be shared.
    async fn disclosed_to(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        destination: &SentTo,
    ) -> sid_core::Result<bool> {
        let approved = self
            .disclosure_held_for(profile, client)
            .await?
            .and_then(|held| held.into_approved());
        let (Some(owner), Some(held)) = (self.evidence_owner(issuer), approved) else {
            return Ok(false);
        };
        let claim = destination.claim();
        let opened = owner
            .held_presentation(profile, issuer.recipient_org, &held, &[claim.to_owned()])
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
}
