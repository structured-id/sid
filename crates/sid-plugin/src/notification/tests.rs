use super::*;

#[test]
fn test_delivery_error_display() {
    assert_eq!(
        DeliveryError::Failed("timeout".into()).to_string(),
        "delivery failed: timeout"
    );
    assert_eq!(
        DeliveryError::NotReachable.to_string(),
        "recipient not reachable via this channel"
    );
    assert_eq!(
        DeliveryError::RateLimited.to_string(),
        "rate limited by provider"
    );
    assert_eq!(
        DeliveryError::NotConfigured.to_string(),
        "channel not configured"
    );
}

#[test]
fn test_notification_priority_serde() {
    let critical = NotificationPriority::Critical;
    let json = serde_json::to_string(&critical).unwrap();
    assert_eq!(json, "\"critical\"");

    let deserialized: NotificationPriority = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized, NotificationPriority::Critical);
}

#[test]
fn test_delivery_status_serde() {
    for status in [
        DeliveryStatus::Accepted,
        DeliveryStatus::Delivered,
        DeliveryStatus::Failed,
        DeliveryStatus::Bounced,
        DeliveryStatus::Pending,
    ] {
        let json = serde_json::to_string(&status).unwrap();
        let deserialized: DeliveryStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(status, deserialized);
    }
}

#[test]
fn test_recipient_serde() {
    let recipient = Recipient {
        profile_id: "prof_123".into(),
        email: Some("alice@sid.example.com".into()),
        phone: Some("+15551234567".into()),
        web_push: None,
        device_token: None,
        locale: "en".into(),
    };

    let json = serde_json::to_string(&recipient).unwrap();
    let deserialized: Recipient = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.profile_id, "prof_123");
    assert_eq!(deserialized.email.as_deref(), Some("alice@sid.example.com"));
}

#[test]
fn test_rendered_message_serde() {
    let msg = RenderedMessage {
        subject: Some("New login detected".into()),
        body: "<h1>New login</h1>".into(),
        body_text: Some("New login from unknown device".into()),
        priority: NotificationPriority::Critical,
        event_type: "sid.session.created.v1".into(),
        opens: None,
    };

    let json = serde_json::to_string(&msg).unwrap();
    let deserialized: RenderedMessage = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.priority, NotificationPriority::Critical);
}

#[test]
fn test_channel_health_serde() {
    let health = ChannelHealth {
        healthy: true,
        message: None,
        last_success: Some(Timestamp::now()),
    };

    let json = serde_json::to_string(&health).unwrap();
    let deserialized: ChannelHealth = serde_json::from_str(&json).unwrap();
    assert!(deserialized.healthy);
}

#[tokio::test]
async fn test_notification_channel_object_safety() {
    struct DummyChannel;

    #[async_trait]
    impl NotificationChannel for DummyChannel {
        fn channel_id(&self) -> &str {
            "test"
        }

        async fn deliver(
            &self,
            _recipient: &Recipient,
            _message: &RenderedMessage,
        ) -> Result<DeliveryReceipt, DeliveryError> {
            Ok(DeliveryReceipt {
                message_id: Some("msg_001".into()),
                channel: "test".into(),
                timestamp: Timestamp::now(),
                provider: "dummy".into(),
            })
        }

        async fn health(&self) -> Result<ChannelHealth, DeliveryError> {
            Ok(ChannelHealth {
                healthy: true,
                message: None,
                last_success: None,
            })
        }
    }

    let channel: Box<dyn NotificationChannel> = Box::new(DummyChannel);
    assert_eq!(channel.channel_id(), "test");

    let health = channel.health().await.unwrap();
    assert!(health.healthy);
}

#[test]
fn test_notification_channel_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    struct DummyChannel;
    #[async_trait]
    impl NotificationChannel for DummyChannel {
        fn channel_id(&self) -> &str {
            "test"
        }
        async fn deliver(
            &self,
            _: &Recipient,
            _: &RenderedMessage,
        ) -> Result<DeliveryReceipt, DeliveryError> {
            unimplemented!()
        }
        async fn health(&self) -> Result<ChannelHealth, DeliveryError> {
            unimplemented!()
        }
    }

    assert_send_sync::<DummyChannel>();
}
