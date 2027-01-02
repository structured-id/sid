// SPDX-License-Identifier: AGPL-3.0-only
//! Invitations another installation sent to an account here: taken with a
//! signed receipt and listed beside this installation's own.

use sid_core::models::ReceivedInvitation;
use sid_fed::participant::Mount;
use sid_proto::sid::v1::account as v1a;

use super::platform::noticing_through;
use super::*;
use crate::account::{Account, AccountError, NoticedInvitation, NoticedInvitations};
use crate::federation_site::{FederationSite, FederationSiteError};
use crate::test_support::member;

/// The host's list, of one holder, newest first.
struct Kept(ProfileId, Mutex<Vec<NoticedInvitation>>);

#[async_trait]
impl NoticedInvitations for Kept {
    async fn newest(
        &self,
        holder: ProfileId,
        limit: u64,
    ) -> sid_core::Result<Vec<NoticedInvitation>> {
        let kept = self.1.lock().unwrap();
        let own = kept.iter().filter(|_| holder == self.0);
        Ok(own.take(limit.try_into().unwrap()).cloned().collect())
    }

    async fn dismiss(
        &self,
        holder: ProfileId,
        id: InviteId,
        _: MutationContext,
    ) -> sid_core::Result<bool> {
        let mut kept = self.1.lock().unwrap();
        let before = kept.len();
        kept.retain(|noticed| holder != self.0 || noticed.id != id);
        Ok(kept.len() < before)
    }

    async fn delivered_to(
        &self,
        _: &crate::account::InvitingSite,
        _: ProfileId,
    ) -> sid_core::Result<Option<crate::account::DeliveredInvitation>> {
        unreachable!("the list confirms nothing")
    }
}

/// An invitation of this installation on `holder`'s list since `at`.
async fn own(d: &Delivering, holder: ProfileId, at: Timestamp) -> InviteId {
    let invite = Invite {
        id: InviteId::generate(),
        code: generate_invite_code(),
        addressee: None,
        ..d.invite.clone()
    };
    d.storage
        .create_invites(std::slice::from_ref(&invite), audit())
        .await
        .unwrap();
    let received = ReceivedInvitation {
        invite_id: invite.id,
        profile_id: holder,
        received_at: at,
        dismissed: false,
    };
    assert!(
        d.storage
            .receive_invitation(&received, audit())
            .await
            .unwrap()
    );
    invite.id
}

fn noticed(at: Timestamp) -> NoticedInvitation {
    NoticedInvitation {
        id: InviteId::generate(),
        site_name: "Recipes ID".into(),
        application_name: Some("Recipes".into()),
        open_url: "https://a.sid.example.com/auth/invitations/x".into(),
        display: None,
        received_at: at,
        expires_at: None,
    }
}

// Both kinds make one list in one order, whose pages neither repeat nor lose
// one; each is dismissed where it is kept, and another account reaches none.
// Bug prevented: a page boundary between the two sources hiding an
// invitation, or one account dismissing another's.
#[tokio::test]
async fn invitations_from_elsewhere_share_the_holders_list() {
    let d = delivering().await;
    let (holder, other) = (d.holder("kim").await, d.holder("lee").await);
    let start = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
    let at = |minute| start - jiff::SignedDuration::from_mins(minute);
    let kept = Arc::new(Kept(
        holder,
        Mutex::new(vec![noticed(at(0)), noticed(at(1)), noticed(at(3))]),
    ));
    let elsewhere: Vec<_> = kept.1.lock().unwrap().iter().map(|n| n.id).collect();
    let (third, last) = (own(&d, holder, at(2)).await, own(&d, holder, at(4)).await);
    let expected = [elsewhere[0], elsewhere[1], third, elsewhere[2], last];

    let codes = sid_authn::otp::OtpService::new(
        d.storage.clone(),
        sid_authn::otp::CodeDelivery { keys: keys() },
    );
    let account = Account::new(d.storage.clone(), Arc::new(codes))
        .with_pages(action_pages(d.storage.clone()))
        .with_noticed_invitations(Some(kept));
    let listed = async |profile: ProfileId| {
        let (mut ids, mut page_token) = (Vec::new(), String::new());
        loop {
            let request = v1a::ListReceivedInvitationsRequest {
                page_size: 2,
                page_token,
            };
            let page = account
                .received_invitations(&member(profile), request)
                .await
                .unwrap();
            ids.extend(
                page.invitations
                    .into_iter()
                    .map(|i| InviteId::try_from(i.invite_id.unwrap()).unwrap()),
            );
            page_token = page.next_page_token;
            if page_token.is_empty() {
                return ids;
            }
        }
    };
    assert_eq!(listed(holder).await, expected);
    assert!(listed(other).await.is_empty());

    let dismiss = async |profile: ProfileId, id: InviteId| {
        let request = v1a::DismissReceivedInvitationRequest {
            invite_id: Some(id.into()),
        };
        account
            .dismiss_received_invitation(&member(profile), request)
            .await
    };
    for id in [elsewhere[1], third] {
        let refused = dismiss(other, id).await;
        assert!(
            matches!(refused, Err(AccountError::InvitationNotFound(_))),
            "{refused:?}"
        );
        dismiss(holder, id).await.unwrap();
    }
    assert_eq!(listed(holder).await, [elsewhere[0], elsewhere[2], last]);
}

// The receipt a site gives for a notice proves to the sender who took exactly
// that notice, at the entry it was sent to; an address the certificate does
// not list gives none. Bug prevented: a receipt for one notice standing for
// another, or a site answering for an entry that is not its own.
#[tokio::test]
async fn a_taken_notice_is_answered_with_the_sites_receipt() {
    let n = noticing_through(true, None).await;
    let site = FederationSite::new(
        n.site.storage.clone(),
        keys(),
        n.site.recipient.clone(),
        n.site.organization,
    );
    let mount = Mount::parse(&n.site.mount).unwrap();
    let receipt = site.invitation_receipt(b"notice", &mount).await.unwrap();
    let signer = site.receipt_signer(&receipt, b"notice", &mount).await;
    assert_eq!(
        signer.unwrap().columns(),
        (
            n.site.organization.into_uuid(),
            crate::federation_site::tests::site_id()
        )
    );
    let another = site.receipt_signer(&receipt, b"another", &mount).await;
    assert!(
        matches!(another, Err(FederationSiteError::Refused(_))),
        "{another:?}"
    );
    let elsewhere = Mount::parse("https://elsewhere.sid.example.com").unwrap();
    let refused = site.invitation_receipt(b"notice", &elsewhere).await;
    assert!(
        matches!(refused, Err(FederationSiteError::NotAnEntry(_))),
        "{refused:?}"
    );
}
