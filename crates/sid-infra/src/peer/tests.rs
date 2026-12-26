use std::sync::Arc;

use http_body_util::{BodyExt, Full};
use prost::Message;
use sid_proto::sid::v1::oidc_provider_service_client::OidcProviderServiceClient;
use sid_proto::sid::v1::{IssuerHandleRequest, ProviderMetadata};

use super::*;
use crate::grpc_error::{ApiError, ErrorReason};

/// The handle the scoped issuers of these tests are addressed by.
pub(crate) const HANDLE: &str = "0123456789abcdef0123456789abcdef";

/// One call an [`Installation`] received.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub(crate) path: String,
    pub(crate) authorization: Option<String>,
    message: Vec<u8>,
}

impl Call {
    pub(crate) fn message<M: Message + Default>(&self) -> M {
        M::decode(self.message.as_slice()).unwrap()
    }
}

/// An answer encoded beforehand, for an installation whose methods answer
/// different messages.
#[derive(Debug, Default)]
pub(crate) struct Encoded(Vec<u8>);

impl Encoded {
    pub(crate) fn of(message: &impl Message) -> Self {
        Self(message.encode_to_vec())
    }
}

impl Message for Encoded {
    fn encode_raw(&self, buf: &mut impl prost::bytes::BufMut) {
        buf.put_slice(&self.0);
    }

    fn merge_field(
        &mut self,
        _: u32,
        _: prost::encoding::WireType,
        _: &mut impl prost::bytes::Buf,
        _: prost::encoding::DecodeContext,
    ) -> Result<(), prost::DecodeError> {
        unreachable!("only sent")
    }

    fn encoded_len(&self) -> usize {
        self.0.len()
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

/// Another installation on the loopback: a real HTTP/2 server answering
/// unary gRPC calls at whatever path they come to, keeping each.
pub(crate) struct Installation {
    /// Its origin, where a root-addressed issuer or a platform is.
    pub(crate) origin: String,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl Installation {
    /// One answering every call with what `answer` makes of it.
    pub(crate) async fn answering<M: Message>(
        answer: impl Fn(&Call) -> Result<M, Status> + Clone + Send + Sync + 'static,
    ) -> Self {
        let calls = Arc::<Mutex<Vec<Call>>>::default();
        let kept = calls.clone();
        let router = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let (answer, kept) = (answer.clone(), kept.clone());
            async move {
                let (head, body) = request.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                let call = Call {
                    path: head.uri.path().to_owned(),
                    authorization: head
                        .headers
                        .get("authorization")
                        .map(|value| value.to_str().unwrap().to_owned()),
                    // Past the frame's flag and length: these calls are unary
                    // and uncompressed.
                    message: body[5..].to_vec(),
                };
                let answered = answer(&call).map(|message| message.encode_to_vec());
                kept.lock().push(call);
                match answered {
                    Ok(message) => framed(&message),
                    Err(status) => status.into_http(),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_routes(tonic::service::Routes::from(router))
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );
        Self { origin, calls }
    }

    /// The scoped issuer it serves.
    pub(crate) fn issuer(&self) -> String {
        format!("{}/i/{HANDLE}", self.origin)
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        self.calls.lock().clone()
    }

    /// The only call it received.
    pub(crate) fn only_call(&self) -> Call {
        let calls = self.calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        calls[0].clone()
    }
}

/// A successful unary answer carrying `message`.
fn framed(message: &[u8]) -> http::Response<axum::body::Body> {
    let mut frame = vec![0];
    frame.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(message);
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
    let body =
        Full::new(bytes::Bytes::from(frame)).with_trailers(std::future::ready(Some(Ok(trailers))));
    http::Response::builder()
        .header("content-type", "application/grpc")
        .body(axum::body::Body::new(body))
        .unwrap()
}

/// An origin nothing listens at.
pub(crate) async fn nobody() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    format!("http://{}", listener.local_addr().unwrap())
}

/// Every reason a peer states, with the status it is stated by.
pub(crate) fn stated(reason: ErrorReason) -> Status {
    ApiError::new(reason, "refused").into()
}

async fn metadata_of(peers: &Peers, issuer: &str) -> Result<String, Status> {
    let peer = peers.at(issuer).unwrap();
    OidcProviderServiceClient::with_origin(peer.channel(), peer.origin())
        .get_provider_metadata(IssuerHandleRequest {
            issuer_handle: peer.issuer_handle(),
        })
        .await
        .map(|metadata| metadata.into_inner().issuer)
}

// A scoped issuer is called below its own path and named in the message; a
// root-addressed one at the gRPC path itself, naming none. Bug prevented: an
// issuer of a shared host called at the host's root, where another
// installation answers for it.
#[tokio::test]
async fn an_issuer_is_called_at_its_own_address() {
    const METHOD: &str = "/sid.v1.authn.OidcProviderService/GetProviderMetadata";
    let served = Installation::answering(|call| {
        Ok(ProviderMetadata {
            issuer: call.path.clone(),
            ..Default::default()
        })
    })
    .await;
    let peers = Peers::default();
    for (issuer, path, handle) in [
        (served.issuer(), format!("/i/{HANDLE}/api{METHOD}"), HANDLE),
        (served.origin.clone(), METHOD.to_owned(), ""),
        (format!("{}/", served.origin), METHOD.to_owned(), ""),
    ] {
        assert_eq!(metadata_of(&peers, &issuer).await.unwrap(), path);
        let call = served.calls().pop().unwrap();
        assert_eq!(call.message::<IssuerHandleRequest>().issuer_handle, handle);
    }
}

// Only an https address, or a loopback one, that names an issuer is called.
// Bug prevented: a code or a signed statement sent unprotected, or to an
// address carrying more than the issuer's.
#[tokio::test]
async fn only_an_issuers_protected_address_is_called() {
    let peers = Peers::default();
    for refused in [
        "http://sid.example.com",
        "http://sid.example.com/i/0123456789abcdef0123456789abcdef",
        "ftp://127.0.0.1",
        "https://user@sid.example.com",
        "https://user:secret@sid.example.com",
        "https://sid.example.com?a=1",
        "https://sid.example.com#f",
        "sid.example.com",
        "",
    ] {
        assert!(
            matches!(peers.at(refused), Err(PeerError::Address(address)) if address == refused),
            "{refused}"
        );
    }
}

// A process whose host selected no TLS provider is told so, instead of
// panicking in the transport.
#[tokio::test]
async fn a_protected_peer_needs_the_hosts_tls_provider() {
    let peers = Peers::default();
    assert!(matches!(
        peers.at("https://sid.example.com"),
        Err(PeerError::ProviderNotSelected)
    ));
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .expect("the test process's only TLS provider");
    assert_eq!(
        peers.at("https://sid.example.com").unwrap().origin(),
        "https://sid.example.com"
    );
}

// The issuers of one installation share its connection, an idle one is let
// go, and only so many are held, the longest unused giving way. Bug
// prevented: a connection opened per call, or one kept for every address
// ever named.
#[tokio::test]
async fn connections_are_shared_and_bounded() {
    let peers = Peers::default();
    let held = |peers: &Peers| peers.open.lock().len();
    peers.at("http://127.0.0.1:1").unwrap();
    peers
        .clone()
        .at(&format!("http://127.0.0.1:1/i/{HANDLE}"))
        .unwrap();
    assert_eq!(held(&peers), 1);

    let aged = |peers: &Peers, by: Duration| {
        for open in peers.open.lock().values_mut() {
            open.used = open.used.checked_sub(by).unwrap();
        }
    };
    aged(&peers, IDLE);
    peers.at("http://127.0.0.1:2").unwrap();
    assert_eq!(held(&peers), 1, "an idle connection stayed");

    aged(&peers, Duration::from_secs(1));
    for port in 3..=MAX_OPEN + 1 {
        peers.at(&format!("http://127.0.0.1:{port}")).unwrap();
    }
    assert_eq!(held(&peers), MAX_OPEN);
    peers.at("http://127.0.0.1:9999").unwrap();
    assert_eq!(held(&peers), MAX_OPEN);
    assert!(!peers.open.lock().contains_key("http://127.0.0.1:2"));
}

// A failed call reads by what is known of it: never sent when no connection
// was made, refused only for a reason the peer states with a deciding
// status, and of unknown outcome otherwise, a limit included (HTTP/2's
// ENHANCE_YOUR_CALM reads as one too). Bug prevented: a status some hop
// wrote taken for the peer's decision, so a spent code or a taken statement
// counted as refused.
#[tokio::test]
async fn a_failure_reads_by_what_is_known_of_it() {
    let unreachable = metadata_of(&Peers::default(), &nobody().await)
        .await
        .unwrap_err();
    assert!(
        matches!(failure(&unreachable), CallFailure::NotSent(_)),
        "{unreachable:?}"
    );

    for (answered, refused) in [
        (stated(ErrorReason::OidcIssuerNotFound), true),
        (stated(ErrorReason::InvalidFieldValue), true),
        (stated(ErrorReason::RateLimitExceeded), false),
        (stated(ErrorReason::InternalError), false),
        (Status::not_found("no route"), false),
        (Status::permission_denied("a gateway"), false),
        (Status::resource_exhausted("calm down"), false),
        (Status::unimplemented("not served"), false),
    ] {
        let served = Installation::answering({
            let answered = answered.clone();
            move |_| Err::<ProviderMetadata, _>(answered.clone())
        })
        .await;
        let status = metadata_of(&Peers::default(), &served.origin)
            .await
            .unwrap_err();
        let read = failure(&status);
        if refused {
            assert!(matches!(read, CallFailure::Refused { .. }), "{read:?}");
        } else {
            assert!(matches!(read, CallFailure::Uncertain(_)), "{read:?}");
        }
    }
}
