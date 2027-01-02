// SPDX-License-Identifier: AGPL-3.0-only
//! Web Push notification channel.
//!
//! Sends a message to a browser's push service (RFC 8030), encrypted to the
//! subscription's keys with the `aes128gcm` content coding (RFC 8188,
//! RFC 8291) and identified with a VAPID token (RFC 8292). The push
//! service's acceptance is a provider receipt: it does not tell whether the
//! browser received or showed the message.

use core::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use jiff::Timestamp;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::EncodePrivateKey;
use p256::{PublicKey, SecretKey};
use reqwest::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use sid_plugin::notification::{
    ChannelHealth, DeliveryError, DeliveryReceipt, NotificationChannel, NotificationPriority,
    Recipient, RenderedMessage, WebPushSender, WebPushSubscription,
};
use zeroize::Zeroizing;

/// VAPID configuration for Web Push. Its debug form redacts the private key.
#[derive(Clone, Debug)]
pub struct VapidConfig {
    /// VAPID subject: a `mailto:` or `https:` contact (RFC 8292 §2.1).
    pub subject: String,
    /// VAPID public key: the uncompressed P-256 point, base64url.
    pub public_key: String,
    /// VAPID private key: the P-256 scalar, base64url; it signs every token.
    pub private_key: SecretString,
}

/// Why VAPID keys cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum VapidError {
    /// The subject is not a `mailto:` or `https:` URI.
    #[error("VAPID subject must be a mailto: or https: URI")]
    Subject,
    /// The private key is not a base64url P-256 scalar.
    #[error("VAPID private key is not a base64url P-256 private key")]
    PrivateKey,
    /// The public key is not the private key's uncompressed point.
    #[error("VAPID public key does not belong to the private key")]
    PublicKey,
    /// The HTTP client could not be built.
    #[error("Web Push HTTP client: {0}")]
    Client(String),
}

/// How long the push service has to answer one message.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// The record size of the encrypted message (RFC 8291 §4: one record of at
/// most 4096 octets).
const RECORD_SIZE: u32 = 4096;

/// The largest plaintext one record carries (RFC 8291 §4).
const MAX_PLAINTEXT: usize = 3993;

/// How long a VAPID token is valid; RFC 8292 §2 allows at most 24 hours.
const TOKEN_LIFETIME: Duration = Duration::from_secs(12 * 3600);

/// How long the push service keeps an undelivered message (RFC 8030 §5.2).
const MESSAGE_TTL: u32 = 24 * 3600;

/// An uncompressed P-256 point: 0x04, then x and y (SEC 1 §2.3.3).
const POINT_LEN: usize = 65;

/// The subscription's authentication secret (RFC 8291 §3.2).
const AUTH_LEN: usize = 16;

/// Which hosts a subscription's endpoint may name. The endpoint comes from a
/// browser, so from whoever controls it; the deployment that composes the
/// channel decides how far it may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushReach {
    /// Public internet hosts only, as a hosted service receiving anyone's
    /// subscriptions needs: the installation's own network stays out of
    /// reach.
    Public,
    /// Any host the installation's network reaches, for an installation
    /// that runs its own push service.
    Network,
}

/// Web Push delivery channel using VAPID.
pub struct WebPushChannel {
    subject: String,
    public_key: String,
    /// The public key's octets, as [`WebPushSender`] gives them to pages.
    point: Vec<u8>,
    signing: EncodingKey,
    http: reqwest::Client,
    reach: PushReach,
    /// RFC 8030 §8 has the push service use TLS; only tests reach a local
    /// endpoint without it.
    require_tls: bool,
}

impl WebPushChannel {
    /// A channel sending with `config` to endpoints within `reach`, its keys
    /// checked: the private key must be a P-256 scalar whose point is the
    /// configured public key. Endpoints must use TLS, and redirects are not
    /// followed: a push service answers for itself.
    pub fn new(config: VapidConfig, reach: PushReach) -> Result<Self, VapidError> {
        let http = match reach {
            PushReach::Public => sid_plugin::http::public_client_builder(),
            PushReach::Network => sid_plugin::http::client_builder(),
        }
        .map_err(|e| VapidError::Client(e.to_string()))?;
        Self::with_client(config, http, reach, true)
    }

    /// The channel with `http` as its client builder.
    fn with_client(
        config: VapidConfig,
        http: reqwest::ClientBuilder,
        reach: PushReach,
        require_tls: bool,
    ) -> Result<Self, VapidError> {
        if !(config.subject.starts_with("mailto:") || config.subject.starts_with("https:")) {
            return Err(VapidError::Subject);
        }
        let scalar = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(config.private_key.expose_secret().trim_end_matches('='))
                .map_err(|_| VapidError::PrivateKey)?,
        );
        let secret = SecretKey::from_slice(&scalar).map_err(|_| VapidError::PrivateKey)?;
        let point = secret.public_key().to_sec1_point(false);
        let configured = URL_SAFE_NO_PAD
            .decode(config.public_key.trim_end_matches('='))
            .map_err(|_| VapidError::PublicKey)?;
        if point.as_bytes() != configured.as_slice() {
            return Err(VapidError::PublicKey);
        }
        let der = secret.to_pkcs8_der().map_err(|_| VapidError::PrivateKey)?;
        let signing = EncodingKey::from_ec_der(der.as_bytes());
        let http = http
            .timeout(DELIVERY_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| VapidError::Client(e.to_string()))?;
        Ok(Self {
            subject: config.subject,
            public_key: URL_SAFE_NO_PAD.encode(point.as_bytes()),
            point: point.as_bytes().to_vec(),
            signing,
            http,
            reach,
            require_tls,
        })
    }

    /// A channel reaching a local endpoint without TLS, as only a test may.
    #[cfg(test)]
    fn local(config: VapidConfig) -> Result<Self, VapidError> {
        let http =
            sid_plugin::http::client_builder().map_err(|e| VapidError::Client(e.to_string()))?;
        Self::with_client(config, http, PushReach::Network, false)
    }

    /// The VAPID public key a page subscribes with (`applicationServerKey`).
    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    /// The VAPID token for the push service at `audience` (RFC 8292 §2).
    fn token(&self, audience: &str) -> Result<String, DeliveryError> {
        #[derive(serde::Serialize)]
        struct Claims<'a> {
            aud: &'a str,
            exp: i64,
            sub: &'a str,
        }
        let exp = Timestamp::now()
            .checked_add(TOKEN_LIFETIME)
            .map_err(|e| DeliveryError::Internal(e.to_string()))?
            .as_second();
        jsonwebtoken::encode(
            &Header::new(Algorithm::ES256),
            &Claims {
                aud: audience,
                exp,
                sub: &self.subject,
            },
            &self.signing,
        )
        .map_err(|e| DeliveryError::Internal(format!("VAPID token: {e}")))
    }
}

/// The subscription's endpoint and keys, checked for sending.
struct Target<'a> {
    endpoint: url::Url,
    point: &'a [u8],
    key: PublicKey,
    auth: &'a [u8],
}

impl<'a> Target<'a> {
    fn of(
        subscription: &'a WebPushSubscription,
        reach: PushReach,
        require_tls: bool,
    ) -> Result<Self, DeliveryError> {
        let invalid = |what: &str| DeliveryError::InvalidRecipient(format!("web push {what}"));
        let endpoint = url::Url::parse(&subscription.endpoint).map_err(|_| invalid("endpoint"))?;
        if require_tls && endpoint.scheme() != "https" {
            return Err(invalid("endpoint is not https"));
        }
        // An IP literal skips the public-only resolver: it must itself be a
        // public address, never the installation's own network.
        if reach == PushReach::Public && !sid_plugin::http::public_destination(&endpoint) {
            return Err(invalid("endpoint is not a public host"));
        }
        // RFC 8291 §3.1 names the uncompressed form in the key derivation.
        if subscription.p256dh.len() != POINT_LEN {
            return Err(invalid("p256dh"));
        }
        let key =
            PublicKey::from_sec1_bytes(&subscription.p256dh).map_err(|_| invalid("p256dh"))?;
        if subscription.auth.len() != AUTH_LEN {
            return Err(invalid("auth"));
        }
        Ok(Self {
            endpoint,
            point: &subscription.p256dh,
            key,
            auth: &subscription.auth,
        })
    }
}

/// A fresh P-256 key: random bytes until they form a valid scalar.
fn ephemeral_key() -> Result<SecretKey, DeliveryError> {
    loop {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| DeliveryError::Internal("entropy".into()))?;
        // A scalar of zero or at least the group order is drawn with
        // probability below 2^-32 and is drawn again.
        if let Ok(key) = SecretKey::from_slice(bytes.as_ref()) {
            return Ok(key);
        }
    }
}

/// `plaintext` encrypted to `target` with the `aes128gcm` content coding
/// (RFC 8291 §3.4, RFC 8188 §2), as one record whose header names the
/// sender's key `sender` and `salt`.
fn encrypt(
    target: &Target<'_>,
    sender: &SecretKey,
    salt: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, DeliveryError> {
    let failed = |what: &str| DeliveryError::Internal(format!("web push encryption: {what}"));
    let sender_point = sender.public_key().to_sec1_point(false);
    let shared = p256::ecdh::diffie_hellman(sender.to_nonzero_scalar(), target.key.as_affine());
    // RFC 8291 §3.3: IKM = HKDF(auth, ecdh_secret, "WebPush: info" || 0x00
    // || ua_public || as_public, 32).
    let mut key_info = Vec::with_capacity(14 + 2 * POINT_LEN);
    key_info.extend_from_slice(b"WebPush: info\0");
    key_info.extend_from_slice(target.point);
    key_info.extend_from_slice(sender_point.as_bytes());
    let mut ikm = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(target.auth), shared.raw_secret_bytes())
        .expand(&key_info, ikm.as_mut())
        .map_err(|_| failed("IKM"))?;
    // RFC 8188 §2.2 and §2.3: the content-encryption key and nonce.
    let prk = Hkdf::<Sha256>::new(Some(salt), ikm.as_ref());
    let mut cek = Zeroizing::new([0u8; 16]);
    prk.expand(b"Content-Encoding: aes128gcm\0", cek.as_mut())
        .map_err(|_| failed("CEK"))?;
    let mut nonce = [0u8; 12];
    prk.expand(b"Content-Encoding: nonce\0", &mut nonce)
        .map_err(|_| failed("nonce"))?;
    // RFC 8188 §2: the last record ends with the 0x02 delimiter, no padding.
    let mut record = Zeroizing::new(Vec::with_capacity(plaintext.len() + 1));
    record.extend_from_slice(plaintext);
    record.push(0x02);
    let cek_array: &[u8; 16] = &cek;
    let sealed = Aes128Gcm::new(cek_array.into())
        .encrypt(&Nonce::from(nonce), record.as_slice())
        .map_err(|_| failed("AES-GCM"))?;
    // RFC 8188 §2.1 header: salt, record size, key id length and key id
    // (the sender's public key, RFC 8291 §4).
    let mut body = Vec::with_capacity(16 + 4 + 1 + POINT_LEN + sealed.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(POINT_LEN as u8);
    body.extend_from_slice(sender_point.as_bytes());
    body.extend_from_slice(&sealed);
    Ok(body)
}

/// The payload the page's service worker shows: a title and a body, and the
/// address choosing it opens, if any.
fn payload(message: &RenderedMessage) -> Result<Vec<u8>, DeliveryError> {
    #[derive(serde::Serialize)]
    struct Shown<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<&'a str>,
        body: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        url: Option<&'a str>,
    }
    serde_json::to_vec(&Shown {
        title: message.subject.as_deref(),
        body: message.body_text.as_deref().unwrap_or(&message.body),
        url: message.opens.as_deref(),
    })
    .map_err(|e| DeliveryError::Internal(e.to_string()))
}

/// Maps the push service's answer onto the delivery outcome (RFC 8030 §5,
/// RFC 8292 §4.2): `201 Created` says the service took the message, which its
/// `Location` names; another success does not say so, and the outcome is
/// unknown. A gone subscription (404, 410) is no recipient any more; a
/// refused message or token is permanent; rate limiting and server errors are
/// worth a retry.
fn classify_status(
    status: StatusCode,
    location: Option<&str>,
) -> Result<Option<String>, DeliveryError> {
    if status == StatusCode::CREATED {
        // RFC 8030 §5 requires the service to name the message. One that does
        // not has taken it all the same: sending again would show it twice.
        // An empty Location names nothing; a relative reference does.
        Ok(location.filter(|l| !l.is_empty()).map(str::to_owned))
    } else if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
        // An expired subscription answers 404 (RFC 8030 §7.3), a removed one
        // 410 at the services browsers use.
        Err(DeliveryError::InvalidRecipient(format!(
            "push subscription is gone: {status}"
        )))
    } else if status.is_success() {
        Err(DeliveryError::Ambiguous(format!(
            "push service answered {status}, which does not say it took the message"
        )))
    } else if status == StatusCode::TOO_MANY_REQUESTS {
        Err(DeliveryError::RateLimited)
    } else if status == StatusCode::REQUEST_TIMEOUT || status.is_server_error() {
        Err(DeliveryError::Failed(format!(
            "push service answered {status}"
        )))
    } else {
        Err(DeliveryError::Rejected(format!(
            "push service answered {status}"
        )))
    }
}

/// The outcome of a request that got no answer. Its text leaves out the
/// endpoint, a capability URL of the subscription.
fn send_failure(error: reqwest::Error) -> DeliveryError {
    let error = error.without_url();
    let mut source: Option<&dyn std::error::Error> = Some(&error);
    while let Some(cause) = source {
        // The endpoint names no public host: sending again cannot help.
        if cause.is::<sid_plugin::http::NoPublicAddress>() {
            return DeliveryError::InvalidRecipient(
                "web push endpoint is not a public host".into(),
            );
        }
        source = cause.source();
    }
    // Only a request that never left (no connection, not built) is known
    // not to have reached the push service; once it may have left, a lost
    // answer leaves the outcome unknown.
    if error.is_connect() || error.is_builder() {
        DeliveryError::Failed(error.to_string())
    } else {
        DeliveryError::Ambiguous(error.to_string())
    }
}

#[async_trait]
impl NotificationChannel for WebPushChannel {
    fn channel_id(&self) -> &str {
        "web_push"
    }

    async fn deliver(
        &self,
        recipient: &Recipient,
        message: &RenderedMessage,
    ) -> Result<DeliveryReceipt, DeliveryError> {
        let subscription = recipient
            .web_push
            .as_ref()
            .ok_or(DeliveryError::NotReachable)?;
        let target = Target::of(subscription, self.reach, self.require_tls)?;
        let plaintext = payload(message)?;
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(DeliveryError::Rejected(
                "message too long for one push record".into(),
            ));
        }
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|_| DeliveryError::Internal("entropy".into()))?;
        let body = encrypt(&target, &ephemeral_key()?, &salt, &plaintext)?;
        let token = self.token(&target.endpoint.origin().ascii_serialization())?;
        let urgency = match message.priority {
            NotificationPriority::Critical => "high",
            NotificationPriority::Transactional | NotificationPriority::Informational => "normal",
        };
        let response = self
            .http
            .post(target.endpoint.as_str())
            .header("TTL", MESSAGE_TTL.to_string())
            .header("Urgency", urgency)
            .header("Content-Encoding", "aes128gcm")
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(
                reqwest::header::AUTHORIZATION,
                format!("vapid t={token}, k={}", self.public_key),
            )
            .body(body)
            .send()
            .await
            .map_err(send_failure)?;
        let message_id = classify_status(
            response.status(),
            response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok()),
        )?;
        Ok(DeliveryReceipt {
            message_id,
            channel: "web_push".into(),
            timestamp: Timestamp::now(),
            provider: format!(
                "web_push:{}",
                target.endpoint.host_str().unwrap_or_default()
            ),
        })
    }

    async fn health(&self) -> Result<ChannelHealth, DeliveryError> {
        Ok(ChannelHealth {
            healthy: true,
            message: Some("VAPID keys configured".into()),
            last_success: None,
        })
    }
}

impl WebPushSender for WebPushChannel {
    fn application_server_key(&self) -> &[u8] {
        &self.point
    }

    fn check(&self, subscription: &WebPushSubscription) -> Result<(), DeliveryError> {
        Target::of(subscription, self.reach, self.require_tls).map(|_| ())
    }
}

#[cfg(test)]
mod tests;
