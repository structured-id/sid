// SPDX-License-Identifier: AGPL-3.0-only
//! An account's choice of notification channels, and its browsers.

use super::*;
use crate::test_support::{keys, member, operation, storage, stored_profile};
use sid_plugin::notification::{
    ChannelHealth, DeliveryError, DeliveryReceipt, NotificationChannel as Channel, Recipient,
    RenderedMessage, WebPushSender,
};
use sid_proto::sid::v1::common::WebPushSubscription as Given;

/// A channel browsers subscribe to; nothing is sent over it here.
struct Subscribed;

#[async_trait::async_trait]
impl Channel for Subscribed {
    fn channel_id(&self) -> &str {
        "web_push"
    }

    async fn deliver(
        &self,
        _: &Recipient,
        _: &RenderedMessage,
    ) -> Result<DeliveryReceipt, DeliveryError> {
        unimplemented!("nothing is sent here")
    }

    async fn health(&self) -> Result<ChannelHealth, DeliveryError> {
        unimplemented!("not asked here")
    }
}

impl WebPushSender for Subscribed {
    fn application_server_key(&self) -> &[u8] {
        &[4; 65]
    }

    fn check(&self, subscription: &WebPushSubscription) -> Result<(), DeliveryError> {
        if subscription.auth.len() == 16 {
            Ok(())
        } else {
            Err(DeliveryError::InvalidRecipient("auth".into()))
        }
    }
}

fn account(storage: Arc<dyn StorageBackend>) -> Account {
    let codes = OtpService::new(
        storage.clone(),
        sid_authn::otp::CodeDelivery { keys: keys() },
    );
    Account::new(storage, Arc::new(codes))
}

/// `profile` signed in with a stored session.
async fn signed_in(storage: &dyn StorageBackend, profile: ProfileId) -> Caller {
    let session = Session::new(
        profile,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    let mut caller = member(profile);
    caller.session_id = session.id.to_string();
    caller
}

fn choice(category: &str, enabled: bool, channels: &[&str]) -> v1a::NotificationCategoryPreference {
    v1a::NotificationCategoryPreference {
        category: category.into(),
        enabled,
        channels: channels.iter().map(|c| (*c).to_owned()).collect(),
        mandatory: false,
    }
}

// A change replaces the categories it names and no other, a repeated command
// does not undo a later one, and security alerts stay on. Bug prevented: one
// switch resetting the rest, or a retry after a lost answer restoring an old
// choice.
#[tokio::test]
async fn a_change_touches_only_the_categories_it_names() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let account = account(storage.clone());
    let caller = member(stored_profile(storage.as_ref(), "kim").await);
    let before = account.notification_preferences(&caller).await.unwrap();

    let update = async |key: &str, categories| {
        let operation = operation(storage.as_ref(), key).await;
        let request = v1a::UpdateNotificationPreferencesRequest { categories };
        account
            .update_notification_preferences(&caller, operation, request)
            .await
    };
    let first = "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d41";
    let to_mail = || vec![choice("invitations", true, &["email", "email"])];
    let changed = update(first, to_mail()).await.unwrap();
    for (was, is) in before.categories.iter().zip(&changed.categories) {
        if is.category == "invitations" {
            assert_eq!(is.channels, ["email"]);
        } else {
            assert_eq!(was, is);
        }
    }
    let second = "0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d42";
    let later = vec![
        choice("invitations", false, &[]),
        choice("security_alerts", false, &["email"]),
    ];
    update(second, later).await.unwrap();
    assert_eq!(update(first, to_mail()).await.unwrap(), changed);

    let now = account.notification_preferences(&caller).await.unwrap();
    let of = |name: &str| now.categories.iter().find(|c| c.category == name).unwrap();
    assert!(!of("invitations").enabled);
    assert!(of("security_alerts").enabled && of("security_alerts").mandatory);
}

// Changes of different categories made at once all stay. Bug prevented: two
// tabs reading the same preferences, the later save restoring what the other
// had just switched off.
#[tokio::test]
async fn concurrent_changes_of_different_categories_all_stay() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let account = account(storage.clone());
    let caller = member(stored_profile(storage.as_ref(), "kim").await);
    let names = ["login_notifications", "session_reminders", "invitations"];
    for round in 0..5 {
        let enabled = round % 2 == 1;
        let change = async |i: usize| {
            let key = format!("0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8e{round}{i}");
            let operation = operation(storage.as_ref(), &key).await;
            let request = v1a::UpdateNotificationPreferencesRequest {
                categories: vec![choice(names[i], enabled, &["email"])],
            };
            account
                .update_notification_preferences(&caller, operation, request)
                .await
                .unwrap();
        };
        tokio::join!(change(0), change(1), change(2));
        let now = account.notification_preferences(&caller).await.unwrap();
        for name in names {
            let held = now.categories.iter().find(|c| c.category == name).unwrap();
            assert_eq!(held.enabled, enabled, "round {round}: {name}");
        }
    }
}

// A choice that names nothing known, one category twice, or no channel for
// security alerts is refused and changes nothing. Bug prevented: a misspelt
// channel silently dropped, leaving the user without notifications.
#[tokio::test]
async fn an_unreadable_choice_changes_nothing() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let account = account(storage.clone());
    let caller = member(stored_profile(storage.as_ref(), "kim").await);
    let before = account.notification_preferences(&caller).await.unwrap();
    let invitations = || choice("invitations", true, &["email"]);
    for (i, categories) in [
        vec![invitations(), choice("news", true, &["email"])],
        vec![invitations(), choice("marketing", true, &["pigeon"])],
        vec![choice("marketing", true, &["webhook"])],
        vec![invitations(), invitations()],
        vec![choice("security_alerts", true, &[])],
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("0192f3a4-7c1e-4b2a-9d4e-3f5a6b7c8d5{i}");
        let refused = account
            .update_notification_preferences(
                &caller,
                operation(storage.as_ref(), &key).await,
                v1a::UpdateNotificationPreferencesRequest { categories },
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(AccountError::InvalidField {
                    field: "categories",
                    ..
                })
            ),
            "{i}: {refused:?}"
        );
    }
    let after = account.notification_preferences(&caller).await.unwrap();
    assert_eq!(after, before);
}

// A browser is the account's that subscribed it last, and only that account
// sees or ends it. Bug prevented: the next user of a shared browser getting,
// or switching off, another's notifications.
#[tokio::test]
async fn a_browser_belongs_to_the_account_that_subscribed_it() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let push = Arc::new(AccountPush::new(
        storage.clone(),
        keys(),
        Arc::new(Subscribed),
    ));
    let account = account(storage.clone()).with_push(Some(push));
    let kim = stored_profile(storage.as_ref(), "kim").await;
    let lee = stored_profile(storage.as_ref(), "lee").await;
    let (kim, lee) = (
        signed_in(storage.as_ref(), kim).await,
        signed_in(storage.as_ref(), lee).await,
    );
    const ENDPOINT: &str = "https://push.sid.example.com/b/1";
    let set = async |caller: &Caller, auth: usize| {
        let request = v1a::SetPushSubscriptionRequest {
            subscription: Some(Given {
                endpoint: ENDPOINT.into(),
                p256dh: vec![4; 65],
                auth: vec![7; auth],
            }),
        };
        account.set_push_subscription(caller, request).await
    };
    let subscribed = async |caller: &Caller| {
        let request = v1a::GetPushStatusRequest {
            endpoint: ENDPOINT.into(),
        };
        let status = account.push_status(caller, request).await.unwrap();
        assert_eq!(status.application_server_key, [4; 65]);
        status.subscribed
    };
    let remove = async |caller: &Caller| {
        let request = v1a::RemovePushSubscriptionRequest {
            endpoint: ENDPOINT.into(),
        };
        account.remove_push_subscription(caller, request).await
    };

    assert!(!subscribed(&kim).await);
    set(&kim, 16).await.unwrap();
    assert!(subscribed(&kim).await && !subscribed(&lee).await);
    remove(&lee).await.unwrap();
    assert!(subscribed(&kim).await, "another account ended it");
    set(&lee, 16).await.unwrap();
    assert!(!subscribed(&kim).await && subscribed(&lee).await);
    remove(&lee).await.unwrap();
    remove(&lee).await.unwrap();
    assert!(!subscribed(&lee).await);

    let refused = set(&kim, 8).await;
    assert!(
        matches!(
            refused,
            Err(AccountError::InvalidField {
                field: "subscription",
                ..
            })
        ),
        "{refused:?}"
    );
}

// An installation without Web Push says so: no key to subscribe with, and a
// subscription refused as not configured. Bug prevented: a page offering
// notifications that never arrive.
#[tokio::test]
async fn an_installation_without_web_push_offers_none() {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let account = account(storage.clone());
    let kim = stored_profile(storage.as_ref(), "kim").await;
    let caller = signed_in(storage.as_ref(), kim).await;
    let status = account
        .push_status(&caller, v1a::GetPushStatusRequest::default())
        .await
        .unwrap();
    assert_eq!(status, v1a::PushStatus::default());
    let request = v1a::SetPushSubscriptionRequest {
        subscription: Some(Given::default()),
    };
    let refused = account.set_push_subscription(&caller, request).await;
    assert!(
        matches!(refused, Err(AccountError::NotConfigured("web_push"))),
        "{refused:?}"
    );
}
