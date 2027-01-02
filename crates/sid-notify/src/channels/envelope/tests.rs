use super::*;
use sid_plugin::notification::NotificationPriority;

fn message(text: Option<&str>) -> RenderedMessage {
    RenderedMessage {
        subject: Some("Hello".into()),
        body: "<p>HTML body</p>".into(),
        body_text: text.map(str::to_owned),
        priority: NotificationPriority::Transactional,
        event_type: "sid.test.v1".into(),
        opens: None,
    }
}

/// What a recipient's server receives of `message` from `sender`.
fn sent(sender: &Sender, text: Option<&str>) -> String {
    let built = sender
        .message("bob@sid.example.com", &message(text), "test-id")
        .unwrap();
    String::from_utf8(built.formatted()).unwrap()
}

/// Bug prevented: the configured Reply-To was stored and shown but never
/// put on a message, so answers went to the sender's unread mailbox.
#[test]
fn a_reply_goes_to_the_configured_address() {
    let sender = Sender::new("noreply@sid.example.com", "SID", "help@sid.example.com").unwrap();
    assert!(sent(&sender, None).contains("Reply-To: help@sid.example.com\r\n"));
    let without = Sender::new("noreply@sid.example.com", "SID", "").unwrap();
    assert!(!sent(&without, None).contains("Reply-To"));
}

/// A name with a comma stays one sender, as one encoded word (RFC 2047 §5),
/// and no name leaves the address. Bug prevented: the name was pasted in front of the address and read back
/// as an address list, so such a name made every message undeliverable.
#[test]
fn the_sender_name_is_taken_as_it_is() {
    let named = Sender::new("noreply@sid.example.com", "Example, Inc.", "").unwrap();
    // "Example, Inc." in base64.
    let name = "=?utf-8?b?RXhhbXBsZSwgSW5jLg==?=";
    assert!(
        sent(&named, None).contains(&format!("From: {name} <noreply@sid.example.com>\r\n")),
        "{}",
        sent(&named, None)
    );
    let unnamed = Sender::new("noreply@sid.example.com", "", "").unwrap();
    assert!(sent(&unnamed, None).contains("From: noreply@sid.example.com\r\n"));
}

/// A text version is sent beside the HTML one when there is one.
#[test]
fn both_versions_are_sent() {
    let sender = Sender::new("noreply@sid.example.com", "SID", "").unwrap();
    let both = sent(&sender, Some("Plain body"));
    assert!(both.contains("multipart/alternative"));
    assert!(both.contains("Plain body") && both.contains("<p>HTML body</p>"));
    assert!(!sent(&sender, None).contains("multipart/alternative"));
}

/// An address that is none is refused, the sender's when the channel is
/// built and the recipient's with the message.
#[test]
fn a_wrong_address_is_refused() {
    for (from, reply_to) in [
        ("noreply", ""),
        ("", ""),
        ("noreply@sid.example.com", "help"),
    ] {
        assert!(matches!(
            Sender::new(from, "SID", reply_to),
            Err(SmtpBuildError::InvalidAddress(_))
        ));
    }
    let sender = Sender::new("noreply@sid.example.com", "SID", "").unwrap();
    assert!(matches!(
        sender.message("not-an-email", &message(None), "test-id"),
        Err(SmtpBuildError::InvalidAddress(_))
    ));
}
