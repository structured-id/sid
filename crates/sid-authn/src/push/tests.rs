// SPDX-License-Identifier: AGPL-3.0-only

use async_trait::async_trait;
use sid_plugin::notification::{
    ChannelHealth, DeliveryReceipt, NotificationChannel, NotificationPriority,
};

use super::*;

/// A push service answering by the endpoint's last segment.
struct Answering;

#[async_trait]
impl NotificationChannel for Answering {
    fn channel_id(&self) -> &str {
        "web_push"
    }

    async fn deliver(
        &self,
        recipient: &Recipient,
        _: &RenderedMessage,
    ) -> Result<DeliveryReceipt, DeliveryError> {
        let subscription = recipient.web_push.as_ref().unwrap();
        match subscription.endpoint.rsplit('/').next().unwrap() {
            answer @ ("taken" | "unnamed") => Ok(DeliveryReceipt {
                message_id: (answer == "taken").then(|| "m1".into()),
                channel: "web_push".into(),
                timestamp: jiff::Timestamp::now(),
                provider: "test".into(),
            }),
            "lost" => Err(DeliveryError::Ambiguous("the answer was lost".into())),
            "gone" => Err(DeliveryError::InvalidRecipient("gone".into())),
            "busy" => Err(DeliveryError::RateLimited),
            other => panic!("{other}"),
        }
    }

    async fn health(&self) -> Result<ChannelHealth, DeliveryError> {
        unimplemented!("not asked here")
    }
}

impl WebPushSender for Answering {
    fn application_server_key(&self) -> &[u8] {
        &[]
    }

    fn check(&self, _: &WebPushSubscription) -> Result<(), DeliveryError> {
        Ok(())
    }
}

// One browser taking the message settles it whatever the others answered; a
// lost answer is never read as a refusal, which would send the same notice
// by another channel; only a subscription that is gone is named as such.
// Bug prevented: a notice doubled by mail after a push that arrived, or a
// busy push service costing a user the subscription.
#[tokio::test]
async fn what_the_browsers_answer_settles_the_notice() {
    let channel: Arc<dyn WebPushSender> = Arc::new(Answering);
    let message = RenderedMessage {
        subject: None,
        body: "x".into(),
        body_text: None,
        priority: NotificationPriority::Transactional,
        event_type: "test".into(),
        opens: None,
    };
    let accepted = || Pushed::Accepted(Some("m1".into()));
    let unknown = || Pushed::Unknown("the answer was lost".into());
    for (answers, pushed, gone) in [
        (vec![], Pushed::NotAccepted, vec![]),
        (vec!["taken"], accepted(), vec![]),
        // Taken without a name: settled all the same.
        (vec!["lost", "unnamed"], Pushed::Accepted(None), vec![]),
        (
            vec!["gone", "lost", "busy", "taken"],
            accepted(),
            vec!["gone"],
        ),
        (vec!["gone", "lost", "busy"], unknown(), vec!["gone"]),
        (vec!["busy", "gone"], Pushed::NotAccepted, vec!["gone"]),
    ] {
        let subscriptions = answers
            .iter()
            .map(|answer| {
                let subscription = WebPushSubscription {
                    endpoint: format!("https://push.sid.example.com/{answer}"),
                    p256dh: Vec::new(),
                    auth: Vec::new(),
                };
                (*answer, subscription)
            })
            .collect();
        let outcome = push(&channel, subscriptions, &message).await;
        assert_eq!(outcome.pushed, pushed, "{answers:?}");
        assert_eq!(outcome.gone, gone, "{answers:?}");
    }
}
