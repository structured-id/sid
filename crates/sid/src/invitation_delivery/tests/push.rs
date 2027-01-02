// SPDX-License-Identifier: AGPL-3.0-only
//! The holder's own browsers come before the mail.

use super::*;
use crate::account_push::SubscribeError;
use sid_core::models::Session;
use sid_core::models::notification::CategoryPreference;
use sid_plugin::notification::{
    ChannelHealth, DeliveryError, DeliveryReceipt, NotificationChannel as Channel, Recipient,
    WebPushSender, WebPushSubscription,
};

/// A push service answering by the endpoint's last segment, and the messages
/// it was given.
#[derive(Default)]
struct PushService(Mutex<Vec<RenderedMessage>>);

#[async_trait]
impl Channel for PushService {
    fn channel_id(&self) -> &str {
        "web_push"
    }

    async fn deliver(
        &self,
        recipient: &Recipient,
        message: &RenderedMessage,
    ) -> Result<DeliveryReceipt, DeliveryError> {
        self.0.lock().unwrap().push(message.clone());
        let endpoint = &recipient.web_push.as_ref().unwrap().endpoint;
        match endpoint.rsplit('/').next().unwrap() {
            answer @ ("taken" | "unnamed") => Ok(DeliveryReceipt {
                message_id: (answer == "taken").then(|| "push-1".into()),
                channel: "web_push".into(),
                timestamp: Timestamp::now(),
                provider: "test".into(),
            }),
            "lost" => Err(DeliveryError::Ambiguous("the answer was lost".into())),
            "gone" => Err(DeliveryError::InvalidRecipient("gone".into())),
            other => panic!("{other}"),
        }
    }

    async fn health(&self) -> Result<ChannelHealth, DeliveryError> {
        unimplemented!("not asked here")
    }
}

impl WebPushSender for PushService {
    fn application_server_key(&self) -> &[u8] {
        &[4; 65]
    }

    fn check(&self, subscription: &WebPushSubscription) -> Result<(), DeliveryError> {
        if subscription.endpoint.starts_with("https://") {
            Ok(())
        } else {
            Err(DeliveryError::InvalidRecipient("no TLS".into()))
        }
    }
}

/// [`Delivering`] in an installation that sends Web Push.
struct Pushing {
    d: Delivering,
    service: Arc<PushService>,
    push: Arc<AccountPush>,
}

async fn pushing() -> Pushing {
    pushing_from(delivering().await)
}

fn pushing_from(mut d: Delivering) -> Pushing {
    let service = Arc::new(PushService::default());
    let push = Arc::new(AccountPush::new(d.storage.clone(), keys(), service.clone()));
    d.handler = d.handler.with_push(Some(push.clone()));
    Pushing { d, service, push }
}

/// How an account is related to the invited mailbox.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Address {
    Primary,
    Secondary,
    /// Signs in with it, but never confirmed it.
    Unconfirmed,
    /// Kept as a contact of the Profile; nobody signs in with it.
    ContactOnly,
    /// Signs in with a spelling the sign-in equates, `k.im@example.com`.
    Equated,
}

impl Pushing {
    async fn subscribe(&self, holder: ProfileId, answer: &str) {
        let session = Session::new(
            holder,
            None,
            Timestamp::now() + jiff::SignedDuration::from_hours(1),
        );
        self.d
            .storage
            .create_session(&session, audit())
            .await
            .unwrap();
        self.push
            .subscribe(holder, session.id, &subscription(answer))
            .await
            .unwrap();
    }

    /// Run `work`, and the mail it leaves owed if it leaves one.
    async fn deliver(&self, work: &ClaimedWork) -> WorkOutcome {
        match self.d.handler.handle(work).await {
            WorkOutcome::DoneWith { mut follow_up, .. } if follow_up.len() == 1 => {
                let mail = claimed(follow_up.remove(0));
                self.d.handler.handle(&mail).await
            }
            outcome => outcome,
        }
    }

    /// `holder` gives up `kim@example.com`, which `next` then confirms.
    async fn hand_over(&self, holder: ProfileId, next: Option<&str>) -> Option<ProfileId> {
        let storage = &self.d.storage;
        for own in storage.list_profile_emails(holder).await.unwrap() {
            storage.delete_profile_email(own.id, audit()).await.unwrap();
        }
        let principal = storage
            .get_principal_by_value(PrincipalType::Email, "kim@example.com")
            .await
            .unwrap();
        if let Some(principal) = principal
            && principal.assigned_profile_id == Some(holder)
        {
            storage
                .unbind_principal(principal.id, holder, audit())
                .await
                .unwrap();
        }
        match next {
            Some(name) => Some(self.addressed_as(name, Address::Primary).await),
            None => None,
        }
    }

    /// The account related as `address` says to `kim@example.com`.
    async fn addressed(&self, address: Address) -> ProfileId {
        self.addressed_as("kim", address).await
    }

    async fn addressed_as(&self, name: &str, address: Address) -> ProfileId {
        let holder = stored_profile(self.d.storage.as_ref(), name).await;
        let spelled = match address {
            Address::Equated => "k.im@example.com",
            _ => "kim@example.com",
        };
        let confirmed = address != Address::Unconfirmed;
        let now = Timestamp::now();
        if address == Address::Secondary {
            self.d.confirmed_address(holder, "main@example.com").await;
        }
        let contact = ProfileEmail {
            id: ProfileEmailId::new(),
            profile_id: holder,
            email: spelled.into(),
            label: EmailLabel::Work,
            custom_label: None,
            is_primary: address != Address::Secondary,
            verified: confirmed,
            verified_at: confirmed.then_some(now),
            code_confirmed_at: None,
            created_at: now,
            updated_at: now,
        };
        self.d
            .storage
            .create_profile_email(&contact, audit())
            .await
            .unwrap();
        if address != Address::ContactOnly {
            let mut principal = Principal::new(holder, PrincipalType::Email, "kim@example.com");
            principal.verified = confirmed;
            principal.verified_at = confirmed.then_some(now);
            self.d
                .storage
                .save_principal(&principal, audit())
                .await
                .unwrap();
        }
        holder
    }

    async fn prefer(&self, holder: ProfileId, channels: Vec<NotificationChannel>) {
        let mut preferences = NotificationPreferences::in_force(holder, None);
        preferences.choose(CategoryPreference {
            category: NotificationCategory::Invitations,
            enabled: true,
            channels,
        });
        self.d
            .storage
            .save_notification_preferences(&preferences, None, audit())
            .await
            .unwrap();
    }

    fn pushed(&self) -> Vec<RenderedMessage> {
        self.service.0.lock().unwrap().clone()
    }

    async fn subscriptions(&self, holder: ProfileId) -> usize {
        self.d
            .storage
            .list_push_subscriptions(holder)
            .await
            .unwrap()
            .len()
    }
}

fn subscription(answer: &str) -> WebPushSubscription {
    WebPushSubscription {
        endpoint: format!("https://push.sid.example.com/{answer}"),
        p256dh: vec![4; 65],
        auth: vec![7; 16],
    }
}

// An invitation to a mailbox is pushed to the account that confirmed exactly
// it, primary or not, opens the same invitation the mail would, and is not
// mailed as well. An account related to the mailbox in any other way is not
// told, and the mailbox gets its one mail. Bug prevented: the invitation shown
// to a user who only wrote the address down, or sent twice.
#[tokio::test]
async fn a_mailbox_is_pushed_only_to_the_account_that_confirmed_it() {
    for (address, told) in [
        (Address::Primary, true),
        (Address::Secondary, true),
        (Address::Unconfirmed, false),
        (Address::ContactOnly, false),
        (Address::Equated, false),
    ] {
        let p = pushing().await;
        let holder = p.addressed(address).await;
        p.subscribe(holder, "taken").await;
        let outcome = p.d.handler.handle(&p.d.owed().await).await;
        if told {
            assert_eq!(
                outcome,
                WorkOutcome::Done(Some("push-1".into())),
                "{address:?}"
            );
            assert!(p.d.sent().is_empty(), "{address:?}: mailed as well");
            assert_eq!(p.d.listed(holder).await, [p.d.invite.id], "{address:?}");
            let [message] = <[RenderedMessage; 1]>::try_from(p.pushed()).unwrap();
            assert_eq!(message.opens, p.d.invite.link().map(String::from));
            let shown = format!("{:?} {}", message.subject, message.body);
            assert!(shown.contains("Shop & Co"), "{shown}");
            assert!(!shown.contains(p.d.invite.code.as_str()), "{shown}");
        } else {
            assert_eq!(
                outcome,
                WorkOutcome::Done(Some("message-1".into())),
                "{address:?}"
            );
            assert!(p.pushed().is_empty(), "{address:?}: pushed");
            assert!(p.d.listed(holder).await.is_empty(), "{address:?}: listed");
            assert_eq!(p.d.sent()[0].0, "kim@example.com", "{address:?}");
        }
    }
}

// What no browser took is mailed once; a browser that is gone is forgotten; a
// push whose answer was lost is tried again and not doubled by mail. Bug
// prevented: a holder told nothing because an old browser was still listed, or
// told twice.
#[tokio::test]
async fn a_push_that_was_not_taken_leaves_the_mail() {
    let p = pushing().await;
    let holder = p.addressed(Address::Primary).await;
    p.subscribe(holder, "gone").await;
    let work = p.d.owed().await;
    assert_eq!(
        p.deliver(&work).await,
        WorkOutcome::Done(Some("message-1".into()))
    );
    assert_eq!(p.d.sent().len(), 1);
    assert_eq!(p.subscriptions(holder).await, 0);

    let p = pushing().await;
    let holder = p.addressed(Address::Primary).await;
    p.subscribe(holder, "lost").await;
    let outcome = p.d.handler.handle(&p.d.owed().await).await;
    assert!(matches!(outcome, WorkOutcome::Ambiguous(_)), "{outcome:?}");
    assert!(p.d.sent().is_empty());
    assert_eq!(p.subscriptions(holder).await, 1);
}

// A push taken by a service that did not name it ends the delivery: nothing is
// sent again and nothing mailed. Bug prevented: the missing name read as an
// unknown outcome, notifying the holder at every retry.
#[tokio::test]
async fn a_push_taken_without_a_name_ends_the_delivery() {
    let p = pushing().await;
    let holder = p.addressed(Address::Primary).await;
    p.subscribe(holder, "unnamed").await;
    let outcome = p.d.handler.handle(&p.d.owed().await).await;
    assert_eq!(outcome, WorkOutcome::Done(None));
    assert_eq!(p.pushed().len(), 1);
    assert!(p.d.sent().is_empty());
}

// One browser took the push while another is gone and cannot be forgotten just
// now: the delivery has still ended. Bug prevented: the failed clean-up read as
// a failed delivery, which pushed the invitation again at every retry.
#[tokio::test]
async fn a_taken_push_ends_the_delivery_though_a_gone_browser_stays() {
    let backend = storage().await;
    let issuer = base_issuer(backend.as_ref()).await;
    let p = pushing_from(delivering_over(backend.clone(), issuer.recipient_org).await);
    let holder = p.addressed(Address::Primary).await;
    p.subscribe(holder, "gone").await;
    p.subscribe(holder, "taken").await;
    sqlx::query(
        "CREATE TRIGGER kept BEFORE DELETE ON push_subscriptions \
         BEGIN SELECT RAISE(ABORT, 'the store is busy'); END",
    )
    .execute(backend.pool())
    .await
    .unwrap();
    let outcome = p.d.handler.handle(&p.d.owed().await).await;
    assert_eq!(outcome, WorkOutcome::Done(Some("push-1".into())));
    assert_eq!(p.subscriptions(holder).await, 2);
}

// The holder's choice of channels holds: mail only skips the browser, and
// neither leaves the invitation in the account. Bug prevented: a channel the
// user turned off used all the same.
#[tokio::test]
async fn the_holders_channels_are_kept() {
    let p = pushing().await;
    let holder = p.addressed(Address::Primary).await;
    p.subscribe(holder, "taken").await;
    p.prefer(holder, vec![NotificationChannel::Email]).await;
    p.deliver(&p.d.owed().await).await;
    assert!(p.pushed().is_empty());
    assert_eq!(p.d.sent().len(), 1);

    let p = pushing().await;
    let holder = p.addressed(Address::Primary).await;
    p.subscribe(holder, "taken").await;
    p.prefer(holder, Vec::new()).await;
    assert_eq!(
        p.d.handler.handle(&p.d.owed().await).await,
        WorkOutcome::DoneWith {
            result: None,
            follow_up: Vec::new(),
        }
    );
    assert!(p.pushed().is_empty() && p.d.sent().is_empty());
    assert_eq!(p.d.listed(holder).await, [p.d.invite.id]);
}

// The account a mailbox belonged to when the invitation was created is the
// only one its delivery reaches: the mailbox passed to another account or
// given up between two attempts ends it, after a push of unknown outcome and
// before the mail alike. Bug prevented: a repeat listing and pushing the
// invitation to the mailbox's next holder, or mailing it there.
#[tokio::test]
async fn a_mailbox_that_changed_hands_is_not_followed() {
    for next in [Some("next"), None] {
        // The push's answer was lost, then the mailbox went.
        let p = pushing().await;
        let kim = p.addressed(Address::Primary).await;
        p.subscribe(kim, "lost").await;
        let work = p.d.owed().await;
        let first = p.d.handler.handle(&work).await;
        assert!(matches!(first, WorkOutcome::Ambiguous(_)), "{first:?}");
        let successor = p.hand_over(kim, next).await;
        if let Some(successor) = successor {
            p.subscribe(successor, "taken").await;
        }
        let again = p.d.handler.handle(&work).await;
        assert!(matches!(again, WorkOutcome::Cancelled(_)), "{again:?}");
        assert_eq!(p.pushed().len(), 1, "{next:?}: pushed again");
        assert!(p.d.sent().is_empty(), "{next:?}: mailed");
        if let Some(successor) = successor {
            assert!(p.d.listed(successor).await.is_empty());
        }

        // No browser took it and the provider was down, then the mailbox went.
        let p = pushing().await;
        let kim = p.addressed(Address::Primary).await;
        let told = p.d.handler.handle(&p.d.owed().await).await;
        let WorkOutcome::DoneWith { mut follow_up, .. } = told else {
            panic!("the mail is owed: {told:?}");
        };
        let mail = claimed(follow_up.remove(0));
        p.d.sent.1.store(true, Ordering::Relaxed);
        let down = p.d.handler.handle(&mail).await;
        assert!(matches!(down, WorkOutcome::Retry(_)), "{down:?}");
        p.d.sent.1.store(false, Ordering::Relaxed);
        p.hand_over(kim, next).await;
        let again = p.d.handler.handle(&mail).await;
        assert!(matches!(again, WorkOutcome::Cancelled(_)), "{again:?}");
        assert!(p.d.sent().is_empty(), "{next:?}: mailed");
    }
}

// A mailbox nobody had confirmed when the invitation was created gets its
// mail, on a repeat too, though an account confirmed it meanwhile. Bug
// prevented: the same invitation by mail and then by push, the first mail's
// answer being lost.
#[tokio::test]
async fn an_unknown_mailbox_stays_a_mailbox() {
    let p = pushing().await;
    let work = p.d.owed().await;
    p.d.sent.1.store(true, Ordering::Relaxed);
    let down = p.d.handler.handle(&work).await;
    assert!(matches!(down, WorkOutcome::Retry(_)), "{down:?}");
    p.d.sent.1.store(false, Ordering::Relaxed);
    let kim = p.addressed(Address::Primary).await;
    p.subscribe(kim, "taken").await;
    let outcome = p.d.handler.handle(&work).await;
    assert_eq!(outcome, WorkOutcome::Done(Some("message-1".into())));
    assert!(p.pushed().is_empty() && p.d.listed(kim).await.is_empty());
    assert_eq!(p.d.sent().len(), 1);
}

// Without a mail provider an address is refused whether or not an account with
// a browser confirmed it, and nothing is created or sent. Bug prevented: the
// invitation taken only where a push can replace the mail, so that the refusal
// tells which addresses have an account.
#[tokio::test]
async fn without_a_provider_every_address_is_refused_alike() {
    let p = pushing().await;
    let admin = stored_profile(p.d.storage.as_ref(), "inviter").await;
    let kim = p.addressed(Address::Primary).await;
    p.subscribe(kim, "taken").await;
    let enrollment = Enrollment::new(p.d.storage.clone())
        .with_pages(action_pages(p.d.storage.clone()))
        .with_mail(keys(), provider(&p.d.storage, false));
    for (address, key) in [
        ("kim@example.com", "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d33"),
        ("nobody@example.com", "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d34"),
    ] {
        let operation = crate::test_support::operation(p.d.storage.as_ref(), key).await;
        let refused = enrollment
            .create_invite(
                Inviter::Administrator(admin),
                operation,
                to_email(&p.d.application, address),
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(EnrollmentError::NotConfigured("email_provider"))
            ),
            "{address}: {refused:?}"
        );
    }
    assert!(p.d.owed_deliveries().await.is_empty());
    assert!(p.pushed().is_empty() && p.d.listed(kim).await.is_empty());
}

// Creating an invitation for a confirmed mailbox settles on its account then,
// and answers as for any other. Bug prevented: the account found anew by each
// attempt, or told apart by the answer.
#[tokio::test]
async fn a_created_invitation_settles_on_the_mailboxes_account() {
    let p = pushing().await;
    let admin = stored_profile(p.d.storage.as_ref(), "inviter").await;
    let kim = p.addressed(Address::Secondary).await;
    p.subscribe(kim, "taken").await;
    let key = "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d32";
    let operation = crate::test_support::operation(p.d.storage.as_ref(), key).await;
    let created = Enrollment::new(p.d.storage.clone())
        .with_pages(action_pages(p.d.storage.clone()))
        .with_mail(keys(), provider(&p.d.storage, true))
        .create_invite(
            Inviter::Administrator(admin),
            operation,
            to_email(&p.d.application, "Kim@Example.com"),
        )
        .await
        .unwrap();
    assert!(!format!("{created:?}").to_lowercase().contains("kim"));
    let [work] = &p.d.owed_deliveries().await[..] else {
        panic!("one delivery is owed");
    };
    let outcome = p.d.handler.handle(work).await;
    assert_eq!(outcome, WorkOutcome::Done(Some("push-1".into())));
    assert_eq!(p.pushed()[0].opens, created.link);
    assert!(p.d.sent().is_empty());
}

// A username's holder with a browser gets the push and no mail, though a
// confirmed address is there. Bug prevented: the two channels chosen apart,
// each telling the holder.
#[tokio::test]
async fn a_usernames_holder_is_pushed_instead_of_mailed() {
    let p = pushing().await;
    let admin = stored_profile(p.d.storage.as_ref(), "inviter").await;
    let kim = p.d.holder("kim").await;
    p.d.confirmed_address(kim, "kim@example.com").await;
    p.subscribe(kim, "taken").await;
    p.d.invite_username(admin, "kim", true, "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d31")
        .await
        .unwrap();
    let outcome = p.d.handler.handle(&p.d.owed_deliveries().await[0]).await;
    assert_eq!(outcome, WorkOutcome::Done(Some("push-1".into())));
    assert_eq!(p.pushed().len(), 1);
    assert!(p.d.sent().is_empty());
}

// A browser is kept sealed, and only one a message can reach, for a session
// that is there. Bug prevented: the capability to push to a browser readable
// in the store, or a browser subscribed by a session already signed out.
#[tokio::test]
async fn a_browser_is_kept_sealed_for_a_live_session() {
    let p = pushing().await;
    let holder = p.addressed(Address::Primary).await;
    p.subscribe(holder, "taken").await;
    let [kept] = &p.d.storage.list_push_subscriptions(holder).await.unwrap()[..] else {
        panic!("one browser is kept");
    };
    assert!(!String::from_utf8_lossy(&kept.sealed).contains("push.sid.example.com"));

    let nobody = sid_core::models::SessionId::generate();
    let refused = p
        .push
        .subscribe(holder, nobody, &subscription("other"))
        .await;
    assert!(
        matches!(refused, Err(SubscribeError::SessionEnded)),
        "{refused:?}"
    );
    let plain = WebPushSubscription {
        endpoint: "http://push.sid.example.com/taken".into(),
        ..subscription("taken")
    };
    let refused = p.push.subscribe(holder, nobody, &plain).await;
    assert!(
        matches!(refused, Err(SubscribeError::Unusable(_))),
        "{refused:?}"
    );
    assert_eq!(p.subscriptions(holder).await, 1);
}
