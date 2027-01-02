use std::sync::Once;

use super::*;
use jsonwebtoken::{DecodingKey, Validation};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn b64(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap()
}

static PROVIDER: Once = Once::new();

/// The process's TLS and JWT signature providers, as the binary installs
/// them.
fn provider() {
    crate::test_crypto::install_tls();
    PROVIDER.call_once(|| sid_crypto::jwt::install_jwt_provider().expect("first installation"));
}

/// A fresh VAPID key pair, as an operator generates it.
fn vapid() -> (VapidConfig, SecretKey) {
    let secret = ephemeral_key().unwrap();
    let config = VapidConfig {
        subject: "mailto:admin@sid.example.com".into(),
        public_key: URL_SAFE_NO_PAD.encode(secret.public_key().to_sec1_point(false).as_bytes()),
        private_key: URL_SAFE_NO_PAD.encode(secret.to_bytes()).into(),
    };
    (config, secret)
}

/// A browser's subscription at `endpoint` and the private key it decrypts
/// with.
fn browser(endpoint: &str) -> (WebPushSubscription, SecretKey, [u8; 16]) {
    let key = ephemeral_key().unwrap();
    let auth = [7u8; 16];
    let subscription = WebPushSubscription {
        endpoint: endpoint.into(),
        p256dh: key.public_key().to_sec1_point(false).as_bytes().to_vec(),
        auth: auth.to_vec(),
    };
    (subscription, key, auth)
}

fn recipient(subscription: Option<WebPushSubscription>) -> Recipient {
    Recipient {
        profile_id: "prof_123".into(),
        email: None,
        phone: None,
        web_push: subscription,
        device_token: None,
        locale: "en".into(),
    }
}

fn message() -> RenderedMessage {
    RenderedMessage {
        subject: Some("Security alert".into()),
        body: "<p>Your profile was opened with its duress PIN</p>".into(),
        body_text: Some("Your profile was opened with its duress PIN".into()),
        priority: NotificationPriority::Critical,
        event_type: "sid.profile.alert.v1".into(),
        opens: None,
    }
}

/// What the browser does with a received body (RFC 8291 §3.4, RFC 8188 §2):
/// the plaintext, or None when it does not decrypt.
fn decrypt(body: &[u8], key: &SecretKey, auth: &[u8]) -> Option<Vec<u8>> {
    let salt = &body[..16];
    let record_size = u32::from_be_bytes(body[16..20].try_into().ok()?);
    let id_len = usize::from(body[20]);
    let sender = PublicKey::from_sec1_bytes(&body[21..21 + id_len]).ok()?;
    let sealed = &body[21 + id_len..];
    assert_eq!(record_size, RECORD_SIZE);
    let shared = p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), sender.as_affine());
    let mut info = b"WebPush: info\0".to_vec();
    info.extend_from_slice(key.public_key().to_sec1_point(false).as_bytes());
    info.extend_from_slice(&body[21..21 + id_len]);
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(auth), shared.raw_secret_bytes())
        .expand(&info, &mut ikm)
        .ok()?;
    let prk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut cek = [0u8; 16];
    prk.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .ok()?;
    let mut nonce = [0u8; 12];
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce).ok()?;
    let mut record = Aes128Gcm::new((&cek).into())
        .decrypt(&Nonce::from(nonce), sealed)
        .ok()?;
    assert_eq!(record.pop(), Some(0x02), "the last record's delimiter");
    Some(record)
}

/// The encryption reproduces RFC 8291 Appendix A octet for octet: the same
/// keys, secret and salt give the same header and ciphertext.
/// Bug prevented: a message the browser cannot decrypt because a label, a
/// key order or the delimiter differs from the standard.
#[test]
fn encryption_matches_rfc_8291_appendix_a() {
    let sender =
        SecretKey::from_slice(&b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")).unwrap();
    let subscription = WebPushSubscription {
        endpoint: "https://push.sid.example.com/s".into(),
        p256dh: b64(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        ),
        auth: b64("BTBZMqHH6r4Tts7J_aSIgg"),
    };
    let salt: [u8; 16] = b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
    let target = Target::of(&subscription, PushReach::Public, true).unwrap();
    let body = encrypt(
        &target,
        &sender,
        &salt,
        b"When I grow up, I want to be a watermelon",
    )
    .unwrap();
    let mut expected = b64(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
    );
    expected.extend(b64(
        "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ",
    ));
    assert_eq!(body, expected);
}

/// What a local push endpoint received for one message.
struct Received {
    head: String,
    body: Vec<u8>,
}

/// How a local push endpoint answers each request.
#[derive(Clone, Copy)]
enum Answer {
    /// `status` with the message's `Location`.
    Status(u16),
    /// `status` naming no message.
    Bare(u16),
    /// `status` with this `Location`.
    Located(u16, &'static str),
    /// No answer: the connection is closed once the request was read.
    Drop,
}

/// A local push endpoint answering every request with `status` and the
/// message's `Location`; the requests it got arrive on the returned channel.
async fn push_service(status: u16) -> (String, tokio::sync::mpsc::UnboundedReceiver<Received>) {
    push_service_answering(Answer::Status(status)).await
}

/// A local push endpoint answering every request as `answer` says.
async fn push_service_answering(
    answer: Answer,
) -> (String, tokio::sync::mpsc::UnboundedReceiver<Received>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (sent, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut data = Vec::new();
            let mut chunk = [0u8; 4096];
            let (head, length) = loop {
                let n = socket.read(&mut chunk).await.unwrap();
                data.extend_from_slice(&chunk[..n]);
                if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8(data[..end].to_vec()).unwrap();
                    let length = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    data.drain(..end + 4);
                    break (head, length);
                }
            };
            while data.len() < length {
                let n = socket.read(&mut chunk).await.unwrap();
                data.extend_from_slice(&chunk[..n]);
            }
            sent.send(Received { head, body: data }).unwrap();
            let reply = match answer {
                Answer::Status(status) => format!(
                    "HTTP/1.1 {status} Answer\r\nLocation: https://push.sid.example.com/m/1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
                Answer::Bare(status) => format!(
                    "HTTP/1.1 {status} Answer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
                Answer::Located(status, location) => format!(
                    "HTTP/1.1 {status} Answer\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
                Answer::Drop => continue,
            };
            socket.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    (format!("http://{address}/push/abc"), received)
}

/// The channel reaching a local endpoint without TLS, as only a test may.
fn local_channel(config: VapidConfig) -> WebPushChannel {
    WebPushChannel::local(config).unwrap()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// A message reaches the push service encrypted to the subscription: only
/// its private key and secret decrypt it to the shown title and body; the
/// VAPID token verifies against the configured key for this endpoint's
/// origin and names the subject; the push service's location is the
/// receipt. A receipt is the provider's, not the browser's.
/// Bug prevented: a message sent in the clear or to the wrong audience, or a
/// receipt issued with nothing sent.
#[tokio::test]
async fn a_message_reaches_the_push_service_encrypted_to_the_subscription() {
    provider();
    let (config, vapid_key) = vapid();
    let (endpoint, mut received) = push_service(201).await;
    let (subscription, key, auth) = browser(&endpoint);
    let channel = local_channel(config.clone());

    let receipt = channel
        .deliver(&recipient(Some(subscription)), &message())
        .await
        .unwrap();
    assert_eq!(
        receipt.message_id.as_deref(),
        Some("https://push.sid.example.com/m/1")
    );
    assert_eq!(receipt.channel, "web_push");

    let got = received.recv().await.unwrap();
    assert_eq!(header(&got.head, "content-encoding"), Some("aes128gcm"));
    assert_eq!(header(&got.head, "ttl"), Some("86400"));
    assert_eq!(header(&got.head, "urgency"), Some("high"));
    let plaintext = decrypt(&got.body, &key, &auth).expect("decrypts with the subscription's key");
    let shown: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(
        shown,
        serde_json::json!({
            "title": "Security alert",
            "body": "Your profile was opened with its duress PIN",
        })
    );
    // Another browser's key does not decrypt it.
    let (_, stranger, _) = browser(&endpoint);
    assert!(decrypt(&got.body, &stranger, &auth).is_none());

    let authorization = header(&got.head, "authorization").unwrap();
    let rest = authorization.strip_prefix("vapid t=").unwrap();
    let (token, k) = rest.split_once(", k=").unwrap();
    assert_eq!(k, config.public_key);
    let point = vapid_key.public_key().to_sec1_point(false);
    let decoding = DecodingKey::from_ec_components(
        &URL_SAFE_NO_PAD.encode(point.x().unwrap()),
        &URL_SAFE_NO_PAD.encode(point.y().unwrap()),
    )
    .unwrap();
    let origin = url::Url::parse(&endpoint)
        .unwrap()
        .origin()
        .ascii_serialization();
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(&[origin]);
    validation.set_required_spec_claims(&["exp", "aud", "sub"]);
    let claims = jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &validation)
        .expect("the VAPID token verifies for the endpoint's origin")
        .claims;
    assert_eq!(claims["sub"], "mailto:admin@sid.example.com");
    let lifetime = claims["exp"].as_i64().unwrap() - Timestamp::now().as_second();
    assert!(
        lifetime > 0 && lifetime <= 24 * 3600,
        "RFC 8292 §2: at most a day"
    );
}

/// The push service's answers map onto the delivery outcomes: a gone
/// subscription is no recipient, which a refused message does not say of
/// its subscription; rate limiting is told, a server error is worth a retry.
/// Bug prevented: retrying a subscription the push service dropped, or
/// dropping one over a message it refused or while it was only busy.
#[tokio::test]
async fn the_push_services_answer_decides_the_outcome() {
    provider();
    let (config, _) = vapid();
    for (status, outcome) in [
        (410, "gone"),
        (404, "gone"),
        (413, "rejected"),
        (429, "rate limited"),
        (500, "failed"),
        (503, "failed"),
    ] {
        let (endpoint, _received) = push_service(status).await;
        let (subscription, _, _) = browser(&endpoint);
        let err = local_channel(config.clone())
            .deliver(&recipient(Some(subscription)), &message())
            .await
            .unwrap_err();
        let got = match err {
            DeliveryError::InvalidRecipient(_) => "gone",
            DeliveryError::Rejected(_) => "rejected",
            DeliveryError::RateLimited => "rate limited",
            DeliveryError::Failed(_) => "failed",
            other => panic!("{status}: {other:?}"),
        };
        assert_eq!(got, outcome, "{status}");
    }
}

/// The address a message opens reaches the browser beside what it shows,
/// and the key a page subscribes with is the configured one.
/// Bug prevented: an invitation shown with nothing to open, or its link in
/// the text a lock screen shows.
#[tokio::test]
async fn a_message_carries_the_address_it_opens() {
    provider();
    let (config, _) = vapid();
    let (endpoint, mut received) = push_service(201).await;
    let (subscription, key, auth) = browser(&endpoint);
    let channel = local_channel(config.clone());
    assert_eq!(
        channel.application_server_key(),
        b64(&config.public_key).as_slice()
    );
    assert!(channel.check(&subscription).is_ok());
    let opens = RenderedMessage {
        opens: Some("https://sid.example.com/invite#c".into()),
        ..message()
    };
    channel
        .deliver(&recipient(Some(subscription)), &opens)
        .await
        .unwrap();
    let got = received.recv().await.unwrap();
    let plaintext = decrypt(&got.body, &key, &auth).unwrap();
    let shown: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(shown["url"], "https://sid.example.com/invite#c");
    assert_eq!(shown["body"], "Your profile was opened with its duress PIN");
}

/// A recipient without a subscription is not reachable here; a malformed
/// one, or an endpoint without TLS, is refused before anything is sent,
/// whatever hosts the installation lets endpoints reach.
/// Bug prevented: a message encrypted to a key the browser does not hold,
/// or sent unprotected to a plain-HTTP address.
#[tokio::test]
async fn an_unusable_subscription_sends_nothing() {
    provider();
    let (config, _) = vapid();
    let channel = WebPushChannel::new(config, PushReach::Network).unwrap();
    assert!(matches!(
        channel.deliver(&recipient(None), &message()).await,
        Err(DeliveryError::NotReachable)
    ));
    let (good, _, _) = browser("https://push.sid.example.com/s/1");
    for bad in [
        WebPushSubscription {
            endpoint: "http://push.sid.example.com/s/1".into(),
            ..good.clone()
        },
        WebPushSubscription {
            endpoint: "not a url".into(),
            ..good.clone()
        },
        WebPushSubscription {
            p256dh: good.p256dh[..33].to_vec(),
            ..good.clone()
        },
        WebPushSubscription {
            p256dh: vec![4; 65],
            ..good.clone()
        },
        WebPushSubscription {
            auth: vec![1; 8],
            ..good.clone()
        },
    ] {
        assert!(
            matches!(
                channel
                    .deliver(&recipient(Some(bad.clone())), &message())
                    .await,
                Err(DeliveryError::InvalidRecipient(_))
            ),
            "{bad:?}"
        );
    }
}

/// A message longer than one record is refused, never cut.
/// Bug prevented: an alert shown truncated, or a request the push service
/// rejects after the channel counted it sent.
#[tokio::test]
async fn a_message_longer_than_one_record_is_refused() {
    provider();
    let (config, _) = vapid();
    let (endpoint, mut received) = push_service(201).await;
    let (subscription, _, _) = browser(&endpoint);
    let long = RenderedMessage {
        body_text: Some("x".repeat(MAX_PLAINTEXT)),
        ..message()
    };
    assert!(matches!(
        local_channel(config)
            .deliver(&recipient(Some(subscription)), &long)
            .await,
        Err(DeliveryError::Rejected(_))
    ));
    assert!(received.try_recv().is_err(), "nothing was sent");
}

/// Keys that cannot sign for the configured public key, a malformed key or
/// a subject that is no contact URI are refused when the channel is built.
/// Bug prevented: browsers subscribed with one public key while tokens are
/// signed with another, every message then refused by the push service.
#[test]
fn mismatched_or_malformed_vapid_keys_are_refused() {
    provider();
    let (config, _) = vapid();
    let (other, _) = vapid();
    assert!(matches!(
        WebPushChannel::new(
            VapidConfig {
                public_key: other.public_key,
                ..config.clone()
            },
            PushReach::Public
        ),
        Err(VapidError::PublicKey)
    ));
    assert!(matches!(
        WebPushChannel::new(
            VapidConfig {
                private_key: "not-a-key".into(),
                ..config.clone()
            },
            PushReach::Public
        ),
        Err(VapidError::PrivateKey)
    ));
    assert!(matches!(
        WebPushChannel::new(
            VapidConfig {
                subject: "admin@sid.example.com".into(),
                ..config.clone()
            },
            PushReach::Public
        ),
        Err(VapidError::Subject)
    ));
    let channel = WebPushChannel::new(config.clone(), PushReach::Public).unwrap();
    assert_eq!(channel.public_key(), config.public_key);
    assert_eq!(channel.channel_id(), "web_push");
}

/// A built channel has usable keys and reports itself healthy.
#[tokio::test]
async fn a_configured_channel_is_healthy() {
    provider();
    let (config, _) = vapid();
    let health = WebPushChannel::new(config, PushReach::Public)
        .unwrap()
        .health()
        .await
        .unwrap();
    assert!(health.healthy);
}

/// `201 Created` says the push service took the message (RFC 8030 §5), also
/// when it breaks that section by naming no message: the receipt then has no
/// id, and no local one stands in for it.
/// Bug prevented: a message the service took sent again, or doubled by mail,
/// because the answer lacked its address.
#[tokio::test]
async fn a_created_message_is_taken_with_or_without_its_name() {
    provider();
    let (config, _) = vapid();
    for (answer, id) in [
        (
            Answer::Status(201),
            Some("https://push.sid.example.com/m/1"),
        ),
        // A relative reference names the message too.
        (Answer::Located(201, "/m/2"), Some("/m/2")),
        (Answer::Bare(201), None),
        (Answer::Located(201, ""), None),
    ] {
        let (endpoint, _received) = push_service_answering(answer).await;
        let (subscription, _, _) = browser(&endpoint);
        let receipt = local_channel(config.clone())
            .deliver(&recipient(Some(subscription)), &message())
            .await
            .unwrap();
        assert_eq!(receipt.message_id.as_deref(), id);
    }
}

/// A success other than `201 Created`, or a connection lost once the request
/// was sent, leaves the outcome unknown.
/// Bug prevented: a message counted as accepted by the push service on an
/// answer that does not say so, or a lost answer counted as never sent.
#[tokio::test]
async fn an_answer_that_takes_no_message_leaves_the_outcome_unknown() {
    provider();
    let (config, _) = vapid();
    for answer in [Answer::Bare(200), Answer::Status(202), Answer::Drop] {
        let (endpoint, mut received) = push_service_answering(answer).await;
        let (subscription, _, _) = browser(&endpoint);
        let err = local_channel(config.clone())
            .deliver(&recipient(Some(subscription)), &message())
            .await
            .unwrap_err();
        assert!(received.try_recv().is_ok(), "the request was sent");
        match err {
            DeliveryError::Ambiguous(text) => {
                // The endpoint is the subscription's capability URL.
                assert!(!text.contains("/push/abc"), "{text}");
            }
            other => panic!("{other:?}"),
        }
    }
}

/// An endpoint on the installation's own network is refused before any
/// connection, by literal address or by a name resolving there: the
/// subscription comes from a browser, so from anyone.
/// Bug prevented: a subscription making the notifier post to an internal
/// service of the installation.
#[tokio::test]
async fn an_internal_endpoint_is_never_reached() {
    provider();
    let (config, _) = vapid();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let channel = WebPushChannel::new(config, PushReach::Public).unwrap();
    for endpoint in [
        format!("https://127.0.0.1:{port}/push/abc"),
        "https://169.254.169.254/latest/meta-data".into(),
        format!("https://localhost:{port}/push/abc"),
    ] {
        let (subscription, _, _) = browser(&endpoint);
        let err = channel
            .deliver(&recipient(Some(subscription)), &message())
            .await
            .unwrap_err();
        assert!(
            matches!(err, DeliveryError::InvalidRecipient(_)),
            "{endpoint}: {err:?}"
        );
    }
    let accepted =
        tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await;
    assert!(accepted.is_err(), "an internal endpoint was connected to");
}

/// An installation running its own push service lets endpoints reach its
/// network: the same internal endpoint is connected to, over TLS still.
/// Bug prevented: the hosted service's restriction forbidding every
/// installation its own push service.
#[tokio::test]
async fn a_network_reach_connects_to_the_installations_own_push_service() {
    provider();
    let (config, _) = vapid();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let channel = WebPushChannel::new(config, PushReach::Network).unwrap();
    let (subscription, _, _) = browser(&format!("https://127.0.0.1:{port}/push/abc"));
    let sending = tokio::spawn(async move {
        channel
            .deliver(&recipient(Some(subscription)), &message())
            .await
    });
    let accepted = tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept()).await;
    assert!(
        accepted.is_ok(),
        "the installation's push service was not reached"
    );
    drop(accepted);
    // The local listener speaks no TLS: the attempt fails, never as a receipt.
    assert!(sending.await.unwrap().is_err());
}

/// Diagnostics name neither the VAPID private key nor the subscription's
/// capability URL or keys.
/// Bug prevented: the signing key or a usable subscription written to logs
/// through a debug print.
#[test]
fn diagnostics_name_no_secret() {
    let (config, _) = vapid();
    let printed = format!("{config:?}");
    assert!(
        !printed.contains(secrecy::ExposeSecret::expose_secret(&config.private_key)),
        "{printed}"
    );
    assert!(printed.contains(&config.public_key));
    let (subscription, _, _) = browser("https://push.sid.example.com/push/secret-path");
    let printed = format!("{subscription:?}");
    assert!(!printed.contains("secret-path"), "{printed}");
    assert!(
        printed.contains("https://push.sid.example.com"),
        "{printed}"
    );
    assert!(
        !printed.contains("p256dh") && !printed.contains("auth"),
        "{printed}"
    );
}
