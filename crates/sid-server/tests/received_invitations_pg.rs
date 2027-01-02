// SPDX-License-Identifier: AGPL-3.0-only
//! Inviting the holder of a username through the services over PostgreSQL:
//! the administrator's invitation reaches the holder's account, which has no
//! email and whose installation has no mail provider, and only that account.
//!
//! Requires sid-test-postgres on port 54399.

use crate::common;

use std::sync::Arc;

use sid::invitation_delivery::{
    INVITE_DELIVERY_KIND, InvitationDelivery, InvitationMail, InvitationMailer,
};
use sid_authn::auth_mail::MailError;
use sid_authn::work_runner::{WorkHandler, WorkOutcome};
use sid_core::models::{
    AuditEntry, ClaimedWork, InviteId, Principal, PrincipalType, Profile, WorkId,
};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::account::account_service_server::AccountService;
use sid_proto::sid::v1::account::{
    DismissReceivedInvitationRequest, ListReceivedInvitationsRequest, ReceivedInvitation,
};
use sid_proto::sid::v1::admin::enrollment_service_server::EnrollmentService;
use sid_proto::sid::v1::admin::{
    CreateInviteRequest, Invite, InviteDestination, RevokeInviteRequest, invite_destination::To,
};
use sid_server::grpc::account_service::AccountServiceImpl;
use sid_server::grpc::enrollment_service::EnrollmentServiceImpl;
use tonic::{Code, Request, Status};
use tonic_types::StatusExt;

/// An installation with no mail provider: nothing may be mailed.
struct NoMail;

#[async_trait::async_trait]
impl InvitationMailer for NoMail {
    async fn invite(&self, _: &InvitationMail) -> Result<Option<String>, MailError> {
        panic!("an installation without a provider mails nothing")
    }

    async fn send(
        &self,
        _: &str,
        _: &sid_plugin::notification::RenderedMessage,
    ) -> Result<Option<String>, MailError> {
        panic!("an installation without a provider mails nothing")
    }
}

struct Installation {
    storage: Arc<dyn StorageBackend>,
    enrollment: EnrollmentServiceImpl,
    account: AccountServiceImpl,
    delivery: InvitationDelivery,
}

async fn installation() -> Installation {
    let backend = sid_storage::testing::prepared_postgres().await;
    common::adopt_operation_period(&backend).await;
    let storage: Arc<dyn StorageBackend> = Arc::new(backend);
    let keys = common::test_key_manager();
    let pages = common::action_pages(storage.clone());
    let verifier = common::test_jwt().shared_verifier();
    let provider = sid::email_provider::MailSettings::new(storage.clone(), keys.clone(), None);
    let codes = sid_authn::otp::OtpService::new(
        storage.clone(),
        sid_authn::otp::CodeDelivery { keys: keys.clone() },
    );
    Installation {
        enrollment: EnrollmentServiceImpl::new(
            storage.clone(),
            verifier.clone(),
            common::test_revocation(),
        )
        .with_action_pages(pages.clone())
        .with_mail(keys.clone(), provider),
        account: AccountServiceImpl::new(
            storage.clone(),
            Arc::new(codes),
            verifier,
            common::test_revocation(),
        )
        .with_action_pages(pages.clone()),
        delivery: InvitationDelivery::new(storage.clone(), keys, pages, Arc::new(NoMail)),
        storage,
    }
}

/// An account of the scenario and its bearer.
struct Account {
    username: String,
    token: String,
}

impl Account {
    /// `message` from this account as one new command.
    fn request<T>(&self, message: T) -> Request<T> {
        let mut request = Request::new(message);
        let bearer = format!("Bearer {}", self.token).parse().unwrap();
        request.metadata_mut().insert("authorization", bearer);
        common::name_new_command(request.metadata_mut());
        request
    }
}

/// Who invites and to what, as the inviter words it.
fn labels() -> sid_proto::sid::v1::common::InviteDisplay {
    sid_proto::sid::v1::common::InviteDisplay {
        inviter_name: "Alex".into(),
        destination_name: "Sunday lunch".into(),
    }
}

impl Installation {
    async fn account(&self, roles: &[&str]) -> Account {
        let id = uuid::Uuid::now_v7().simple().to_string();
        let username = format!("inv{}", &id[id.len() - 20..]);
        let mut profile = Profile::new(Some(username.clone()));
        profile.roles = roles.iter().map(|role| (*role).to_owned()).collect();
        let audit = || AuditEntry::system("test", "account").into();
        self.storage
            .create_profile(&profile, audit())
            .await
            .unwrap();
        let principal = Principal::new(profile.id, PrincipalType::Username, &username);
        self.storage
            .save_principal(&principal, audit())
            .await
            .unwrap();
        let token = common::issue_token(&common::test_jwt(), &profile, &["openid".to_string()]);
        Account { username, token }
    }

    async fn invite(&self, admin: &Account, username: &str) -> Invite {
        let request = CreateInviteRequest {
            destination: Some(InviteDestination {
                to: Some(To::LocalUsername(username.to_owned())),
            }),
            display: Some(labels()),
            ..Default::default()
        };
        self.enrollment
            .create_invite(admin.request(request))
            .await
            .unwrap()
            .into_inner()
    }

    /// Run the delivery `invite` owes, if it owes one.
    async fn deliver(&self, invite: &Invite) -> Option<WorkOutcome> {
        let id: InviteId = invite.id.clone().unwrap().try_into().unwrap();
        let owed = self
            .storage
            .export_work()
            .await
            .unwrap()
            .into_iter()
            .find(|work| {
                work.record.kind.as_str() == INVITE_DELIVERY_KIND
                    && work.payload.starts_with(id.as_uuid().as_bytes())
            })?;
        let now = jiff::Timestamp::now();
        let claimed = ClaimedWork {
            id: WorkId::new(),
            kind: owed.record.kind,
            payload: owed.payload,
            attempt: 1,
            max_attempts: 10,
            generation: 1,
            expires_at: owed.record.expires_at,
            created_at: now,
            due_at: now,
        };
        Some(self.delivery.handle(&claimed).await)
    }

    async fn received(&self, account: &Account) -> Vec<ReceivedInvitation> {
        self.account
            .list_received_invitations(account.request(ListReceivedInvitationsRequest::default()))
            .await
            .unwrap()
            .into_inner()
            .invitations
    }

    async fn dismiss(&self, account: &Account, invite: &Invite) -> Result<(), Status> {
        let request = DismissReceivedInvitationRequest {
            invite_id: invite.id.clone(),
        };
        self.account
            .dismiss_received_invitation(account.request(request))
            .await
            .map(tonic::Response::into_inner)
    }
}

// The holder finds the invitation in its account with the link that opens it;
// another account neither sees nor dismisses it. Dismissed, it leaves the list
// and stays usable at its inviter; revoked, one leaves the list by itself.
// Bug prevented: a holder without email out of reach, one account's
// invitation open to another, or a list offering links that no longer work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invitation_for_a_username_appears_in_its_holders_account() {
    let i = installation().await;
    let admin = i.account(&["admin"]).await;
    let (holder, other) = (i.account(&[]).await, i.account(&[]).await);

    let invite = i.invite(&admin, &holder.username).await;
    let outcome = i.deliver(&invite).await;
    assert!(
        matches!(outcome, Some(WorkOutcome::DoneWith { ref follow_up, .. }) if follow_up.is_empty()),
        "{outcome:?}"
    );
    let [received] = <[ReceivedInvitation; 1]>::try_from(i.received(&holder).await).unwrap();
    assert_eq!(received.invite_id, invite.id);
    // The administrator's own name is never shown, only the inviter's words.
    assert_eq!(received.display, Some(labels()));
    assert_ne!(received.site_name, admin.username);
    assert_eq!(received.application_name, "");
    assert_eq!(Some(&received.open_url), invite.link.as_ref());
    assert!(received.received_at.is_some());
    // The deadline the invitation really has: the stored one, which a store
    // keeps less finely than the answer to the creation states it.
    let id: InviteId = invite.id.clone().unwrap().try_into().unwrap();
    let stored = i.storage.get_invite(id).await.unwrap().unwrap();
    let shown = received.expires_at.expect("an invitation that ends");
    assert_eq!(
        jiff::Timestamp::new(shown.seconds, shown.nanos).unwrap(),
        stored.expires_at.unwrap()
    );

    assert!(i.received(&other).await.is_empty());
    let refused = i.dismiss(&other, &invite).await.unwrap_err();
    assert_eq!(refused.code(), Code::NotFound);
    let details = refused.get_error_details();
    assert_eq!(details.error_info().unwrap().reason, "INVITE_NOT_FOUND");

    i.dismiss(&holder, &invite).await.unwrap();
    i.dismiss(&holder, &invite).await.unwrap();
    assert!(i.received(&holder).await.is_empty());
    let stored = i.storage.get_invite(id).await.unwrap().unwrap();
    assert!(stored.is_usable());

    let revoked = i.invite(&admin, &holder.username).await;
    i.deliver(&revoked).await.expect("a delivery is owed");
    assert_eq!(i.received(&holder).await.len(), 1);
    i.enrollment
        .revoke_invite(admin.request(RevokeInviteRequest {
            invite_id: revoked.id.clone(),
        }))
        .await
        .unwrap();
    assert!(i.received(&holder).await.is_empty());
}

// A username nobody holds is accepted like any other and owes nothing. Bug
// prevented: the invitation API telling which accounts exist.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invitation_for_an_unknown_username_is_accepted() {
    let i = installation().await;
    let admin = i.account(&["admin"]).await;
    let invite = i.invite(&admin, "nobody-holds-this").await;
    assert!(invite.active);
    assert!(invite.link.is_some());
    assert_eq!(i.deliver(&invite).await, None);
}
