// SPDX-License-Identifier: AGPL-3.0-only
//! The invite of this installation a user accepts by signing in to the
//! application it leads to. The application names it in its authorization
//! request; naming proves nothing. It is accepted only for the application it
//! was created for and by the user it is for, and the application hears of no
//! refusal. The acceptance itself is recorded with the redemption of the code.

use std::pin::Pin;

use sid_authn::target::Target;
use sid_core::Error as SidError;
use sid_core::models::consent::ClaimType;
use sid_core::models::own_use::OwnUse;
use sid_core::models::{
    ACCEPTANCE_READ, InvitationStanding, Invite, InviteAddressee, InviteId, OAuth2Client,
    OidcIssuer, ProfileId, ResourceId, Session,
};
use sid_proto::sid::v1::OAuth2AuthorizeRequest;
use tracing::warn;

use super::OAuth;
use super::authorization::PendingAuthorization;
use super::invitation_link::InvitationLink;
use crate::account::{DeliveredInvitation, NoticedInvitation, SentTo};

/// How an authorization request names an invite: as the application's
/// invitation page received it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NamedInvite {
    /// The code of its link.
    Code(String),
    /// The reference of a delivered notice, which is no secret.
    Reference(InviteId),
}

impl NamedInvite {
    /// The invite `request` names; a reference that cannot be one names none.
    pub(super) fn of(request: &OAuth2AuthorizeRequest) -> Option<Self> {
        Self::from_parameters(request.invite.as_deref(), request.invitation.as_deref())
    }

    /// The invite the two request parameters name; only the reference is read
    /// when both are there.
    pub(super) fn from_parameters(invite: Option<&str>, invitation: Option<&str>) -> Option<Self> {
        match invitation {
            Some(reference) => reference_id(reference).map(Self::Reference),
            None => invite.map(|code| Self::Code(code.to_owned())),
        }
    }
}

/// The invite a notice's reference names: its identifier's bytes in
/// base64url, as [`crate::action_pages::ActionPages::notice_link`] writes it.
fn reference_id(reference: &str) -> Option<InviteId> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(reference)
        .ok()?;
    let id = uuid::Uuid::from_slice(&bytes).ok()?;
    InviteId::from_uuid(id).ok()
}

/// What the invite a request names is for the session authorizing it.
#[derive(Debug)]
pub(super) enum InviteForSession {
    /// Nothing to accept. The sign-in is the same without it.
    NotTheirs,
    /// Only the authority that keeps the user's account says whether the
    /// invite is theirs, and this session's entry did not ask it.
    EntryOwed,
    /// It is theirs, once `link` is settled or the user agrees to it.
    Theirs { id: InviteId, link: InvitationLink },
}

impl OAuth {
    /// Whether an authorization of `scopes` for `target` of `issuer` reads
    /// accepted invites: only such a request accepts one.
    pub(super) fn reads_acceptance(
        issuer: &OidcIssuer,
        target: &Target,
        scopes: &[String],
    ) -> bool {
        scopes.iter().any(|scope| scope == ACCEPTANCE_READ)
            && target.audience().as_str()
                == sid_authn::issuer::enrollment_api_endpoint(&issuer.canonical_url)
            && !target
                .granted_scopes(&[ACCEPTANCE_READ.to_owned()])
                .is_empty()
    }

    /// Whether `pending`, a request of `client`, names an invite only the
    /// user's own authority answers for, and `session` came without its
    /// answer. A request that cannot be read so owes none: what is wrong with
    /// it is its authorization's to say.
    pub(super) async fn invite_entry_owed(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        session: &Session,
        pending: &PendingAuthorization,
    ) -> Result<bool, SidError> {
        let Some(named) = pending.named_invite() else {
            return Ok(false);
        };
        let Ok(target) = self
            .select_target(issuer, client, pending.resources())
            .await
        else {
            return Ok(false);
        };
        if !pending.reads_acceptance(issuer, client, &target) {
            return Ok(false);
        }
        let found = self
            .named_invite((client, issuer), session, target.resource_id(), named)
            .await?;
        Ok(matches!(found, InviteForSession::EntryOwed))
    }

    /// The stored invite `named`, when it was created for `client`'s
    /// application.
    async fn invite_of(
        &self,
        client: &OAuth2Client,
        named: &NamedInvite,
    ) -> Result<Option<Invite>, SidError> {
        let invite = match named {
            NamedInvite::Code(code) => self.storage.get_invite_by_code(code).await?,
            NamedInvite::Reference(id) => self.storage.get_invite(*id).await?,
        };
        Ok(invite.filter(|invite| {
            invite.page.as_ref().and_then(|page| page.application()) == Some(client.application_id)
        }))
    }

    /// The invite a federated entry of `client` names to the user's
    /// authority: `named`, when that authority is the one that answers for it.
    pub(super) async fn invite_to_confirm(
        &self,
        client: &OAuth2Client,
        named: &NamedInvite,
    ) -> Result<Option<InviteId>, SidError> {
        Ok(self
            .invite_of(client, named)
            .await?
            .filter(|invite| invite.is_usable() && answered_elsewhere(invite))
            .map(|invite| invite.id))
    }

    /// What the invite `named` by `client`'s request is for `session`. Boxed:
    /// few requests name one, and every authorization would carry the size of
    /// this read.
    pub(super) fn named_invite<'a>(
        &'a self,
        (client, issuer): (&'a OAuth2Client, &'a OidcIssuer),
        session: &'a Session,
        resource: ResourceId,
        named: NamedInvite,
    ) -> Pin<Box<dyn Future<Output = Result<InviteForSession, SidError>> + Send + 'a>> {
        Box::pin(async move {
            let Some(invite) = self.invite_of(client, &named).await? else {
                return Ok(InviteForSession::NotTheirs);
            };
            let profile = session.profile_id;
            let standing = self.storage.invitation_standing(profile, invite.id).await?;
            let recorded = standing.accepted_at.is_some() || standing.redeemed_at.is_some();
            if !recorded {
                match &invite.addressee {
                    // For whoever holds its code: the reference, which is in
                    // every notice and answer, shows no code.
                    None if matches!(named, NamedInvite::Reference(_)) => {
                        return Ok(InviteForSession::NotTheirs);
                    }
                    Some(_)
                        if answered_elsewhere(&invite) && session.invitation != Some(invite.id) =>
                    {
                        return Ok(if invite.is_usable() {
                            InviteForSession::EntryOwed
                        } else {
                            InviteForSession::NotTheirs
                        });
                    }
                    _ => {}
                }
            }
            let link = self
                .invite_link((client, issuer), profile, resource, (&invite, standing))
                .await?;
            Ok(match link {
                InvitationLink::NotDelivered => InviteForSession::NotTheirs,
                link => InviteForSession::Theirs {
                    id: invite.id,
                    link,
                },
            })
        })
    }

    /// What accepting invite `id`, found to be `profile`'s when its request
    /// arrived, takes now.
    pub(super) async fn kept_invite_link(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        resource: ResourceId,
        id: InviteId,
    ) -> InvitationLink {
        let read = async {
            let named = NamedInvite::Reference(id);
            let Some(invite) = self.invite_of(client, &named).await? else {
                return Ok(InvitationLink::NotDelivered);
            };
            let standing = self.storage.invitation_standing(profile, id).await?;
            self.invite_link((client, issuer), profile, resource, (&invite, standing))
                .await
        };
        read.await.unwrap_or_else(|e| {
            warn!(invite = %id, error = %e, "a named invite is not read");
            InvitationLink::NotDelivered
        })
    }

    /// What accepting `invite` takes of `profile`: its decision, where the
    /// application would learn that the name or address it invited is this
    /// account's. Nothing is left to decide once it was accepted, for an
    /// invite addressed to nobody, and for one another authority delivered,
    /// whose user decided there.
    async fn invite_link(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        resource: ResourceId,
        (invite, standing): (&Invite, InvitationStanding),
    ) -> Result<InvitationLink, SidError> {
        let retention = self.storage.operation_period_policy().await?.retention;
        let recoverable_since = jiff::Timestamp::now()
            .checked_sub(retention)
            .map_err(|e| SidError::Internal(format!("operation result retention: {e}")))?;
        if !invite.admits_acceptance(standing, recoverable_since) {
            return Ok(InvitationLink::NotDelivered);
        }
        if standing.accepted_at.is_some() {
            return Ok(InvitationLink::Settled);
        }
        let sent_to = match &invite.addressee {
            None
            | Some(InviteAddressee::FederatedHolder | InviteAddressee::FederatedMailbox(_)) => {
                return Ok(InvitationLink::Settled);
            }
            Some(InviteAddressee::Mailbox(_)) => {
                let Some(mailbox) = crate::invited_mailbox::of(self.keys.as_ref(), invite)
                    .await
                    .map_err(|e| SidError::Unavailable(format!("an invitation's address: {e}")))?
                else {
                    return Ok(InvitationLink::NotDelivered);
                };
                // Whoever registered by it confirmed the address then.
                if standing.redeemed_at.is_none()
                    && crate::invitation_delivery::mailbox_holder(self.storage.as_ref(), &mailbox)
                        .await?
                        != Some(profile)
                {
                    return Ok(InvitationLink::NotDelivered);
                }
                SentTo::Email(mailbox)
            }
            Some(InviteAddressee::LocalHolder) => {
                // The holder is fixed by the delivery, whatever name the
                // account has since.
                let username = match standing.received {
                    true => self
                        .storage
                        .get_profile(profile)
                        .await?
                        .and_then(|p| p.username),
                    false => None,
                };
                let Some(username) = username else {
                    return Ok(InvitationLink::NotDelivered);
                };
                SentTo::Username(username)
            }
        };
        if self
            .knows((client, issuer), profile, resource, &sent_to)
            .await?
        {
            return Ok(InvitationLink::Settled);
        }
        Ok(InvitationLink::Owed(Box::new(DeliveredInvitation {
            shown: self.shown(client, invite).await?,
            sent_to,
        })))
    }

    /// Whether `client` may already read `sent_to` of `profile`: as the
    /// organization's own application with its registered scopes, or by what
    /// the user approved for it.
    async fn knows(
        &self,
        (client, issuer): (&OAuth2Client, &OidcIssuer),
        profile: ProfileId,
        resource: ResourceId,
        sent_to: &SentTo,
    ) -> Result<bool, SidError> {
        let own = if self.organization_operates_client(issuer, client).await? {
            let values = self.current_values(profile).await?;
            OwnUse::of(
                &client.claim_requests,
                &client.allowed_scopes,
                &values,
                super::own_application::use_of(&client.client_id, resource),
            )
            .ok()
            .map(|own| (own, resource))
        } else {
            None
        };
        let released = self
            .released_claims(profile, &client.client_id, own)
            .await?;
        Ok(released.iter().any(|claim| {
            claim.claim_type == ClaimType::Data
                && claim.claim_name == sent_to.claim()
                && sent_to.is(&claim.disclosed.value)
        }))
    }

    /// `invite` as the user is shown it before deciding.
    async fn shown(
        &self,
        client: &OAuth2Client,
        invite: &Invite,
    ) -> Result<NoticedInvitation, SidError> {
        let site_name = self
            .storage
            .web_settings()
            .await?
            .and_then(|settings| settings.site_name)
            .unwrap_or_default();
        let application = self.storage.get_application(client.application_id).await?;
        Ok(NoticedInvitation {
            id: invite.id,
            site_name,
            application_name: application.map(|application| application.name),
            // It is open already: this is its application's sign-in.
            open_url: String::new(),
            display: invite.display.clone(),
            received_at: invite.created_at,
            expires_at: invite.expires_at,
        })
    }
}

/// Whether another authority keeps the user `invite` is for and answers that
/// it was delivered to them.
fn answered_elsewhere(invite: &Invite) -> bool {
    matches!(
        invite.addressee,
        Some(InviteAddressee::FederatedHolder | InviteAddressee::FederatedMailbox(_))
    )
}

#[cfg(test)]
mod tests;
