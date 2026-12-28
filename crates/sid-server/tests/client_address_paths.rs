// SPDX-License-Identifier: AGPL-3.0-only
//! The client address a service reads, over the transports a server serves:
//! the HTTP form, gRPC-Web and native gRPC on the HTTP port, and native gRPC
//! on the gRPC port. A proxy the server trusts reports the client, from the
//! actual peer through the trusted hops (RFC 7239 §8.1, RFC 9110 §5.3); a
//! caller the server does not trust cannot name another address, and an
//! address a trusted report does not resolve is refused, never replaced by
//! the proxy's own. Every transport gives the same answer.
//!
//! Each test configures the process's edge trust before it starts a server,
//! as a deployment does, so each runs in a process of its own (nextest).

#![cfg(feature = "http")]

use crate::common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use sid_authn::issuer::IssuerRegistry;
use sid_proto::sid::v1::operation_service_client::OperationServiceClient;
use sid_proto::sid::v1::operation_service_server::{OperationService, OperationServiceServer};
use sid_proto::sid::v1::{GetOperationPeriodRequest, OperationPeriod};
use tonic::transport::Channel;
use tonic::{Code, Request, Response, Status};

/// Answers with the client address the service reads, in the message of a
/// refusal every transport carries: `client <ip>` or `client none`. An
/// address that did not resolve is the shared reader's own refusal.
struct Probe;

#[tonic::async_trait]
impl OperationService for Probe {
    async fn get_operation_period(
        &self,
        request: Request<GetOperationPeriodRequest>,
    ) -> Result<Response<OperationPeriod>, Status> {
        let client = sid_infra::http::client_ip(&request)?;
        let client = client.map_or_else(|| "none".to_owned(), |ip| ip.to_string());
        // The proofs that reached the service, when any did: their consumers
        // refuse more than one, so the edge must hand on every one it got.
        let proofs = request.metadata().get_all("dpop").iter().count();
        Err(Status::failed_precondition(if proofs == 0 {
            format!("client {client}")
        } else {
            format!("client {client} proofs {proofs}")
        }))
    }
}

/// What a call answered: the client the service read, or another refusal.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Client(String),
    Refused(Code),
}

fn seen(code: Code, message: &str) -> Seen {
    match (code, message.strip_prefix("client ")) {
        (Code::FailedPrecondition, Some(client)) => Seen::Client(client.to_owned()),
        _ => Seen::Refused(code),
    }
}

/// The settings a deployment gives the edge, set before any server starts.
fn edge(settings: &[(&str, &str)]) {
    for (name, value) in settings {
        // SAFETY: the test's only thread so far; its runtime starts after.
        unsafe { std::env::set_var(name, value) };
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The probe on an HTTP port listening on `bind`, as a server's HTTP port
/// serves its services behind the transcoder. Returns the base URL.
async fn http_port(bind: &str) -> String {
    let data = tempfile::tempdir().unwrap();
    let storage: Arc<dyn sid_plugin::StorageBackend> = Arc::new(
        sid_storage::sqlite::SqliteBackend::new(data.path().join("sid.db").to_str().unwrap())
            .await
            .unwrap(),
    );
    // The registry outlives the directory only as long as the test does.
    std::mem::forget(data);
    let issuers = Arc::new(IssuerRegistry::new(storage, common::test_key_manager()));
    let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let proxy = sid_server::serve::http_transcoder(Some(bind), None, None)
        .unwrap()
        .expect("a bind address gives a transcoder");
    let routes = tonic::service::Routes::new(OperationServiceServer::new(Probe));
    let upstream = sid_server::serve::transcoder_upstream(
        routes,
        issuers,
        Vec::new(),
        std::sync::Arc::new(sid_infra::route::BrowserSurface::builtin().clone()),
    );
    tokio::spawn(async move {
        sid_infra::http::serve_on(
            &proxy,
            upstream,
            listener,
            std::future::pending(),
            Duration::from_secs(1),
        )
        .await
        .unwrap()
    });
    format!("http://{addr}")
}

/// The probe on a gRPC port behind the edge layer the server puts there for
/// the proxies `trusted` names. Returns the base URL.
async fn grpc_port(bind: &str, trusted: &str) -> String {
    let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let edge = sid_infra::http::edge_layer(trusted).unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .layer(edge)
            .add_service(OperationServiceServer::new(Probe))
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
            .await
            .unwrap()
    });
    format!("http://{addr}")
}

fn http_client() -> reqwest::Client {
    common::crypto::with_tls(sid_plugin::client_builder)
        .build()
        .unwrap()
}

/// How a call reaches the probe.
#[derive(Clone, Copy, Debug)]
enum Transport {
    Http,
    GrpcWeb,
    Grpc,
}

const TRANSPORTS: [Transport; 3] = [Transport::Http, Transport::GrpcWeb, Transport::Grpc];

/// What the probe at `base` reads for a call over `transport` carrying
/// `headers` as the client sent them.
async fn probe(base: &str, transport: Transport, headers: &[(&str, &str)]) -> Seen {
    match transport {
        Transport::Http => {
            let mut request = http_client().get(format!("{base}/v1/operations/period"));
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let response = request.send().await.unwrap();
            let status = response.status();
            let body: serde_json::Value = response.json().await.unwrap();
            let message = body["message"].as_str().unwrap_or_default();
            let code = match status {
                reqwest::StatusCode::BAD_REQUEST => {
                    // A failed precondition and an invalid argument share 400;
                    // only the probe's answer starts with "client ".
                    if message.starts_with("client ") {
                        Code::FailedPrecondition
                    } else {
                        Code::InvalidArgument
                    }
                }
                reqwest::StatusCode::INTERNAL_SERVER_ERROR => Code::Internal,
                other => panic!("unexpected HTTP status {other}: {body}"),
            };
            seen(code, message)
        }
        Transport::GrpcWeb => {
            let encoded = GetOperationPeriodRequest {}.encode_to_vec();
            let mut body = vec![0u8];
            body.extend_from_slice(&u32::try_from(encoded.len()).unwrap().to_be_bytes());
            body.extend_from_slice(&encoded);
            let mut request = http_client()
                .post(format!(
                    "{base}/api/{}/GetOperationPeriod",
                    sid_proto::sid::v1::operation_service_server::SERVICE_NAME
                ))
                .header("content-type", "application/grpc-web+proto")
                .header("x-grpc-web", "1")
                .body(body);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let response = request.send().await.unwrap();
            let status = response
                .headers()
                .get("grpc-status")
                .map(|v| v.to_str().unwrap().to_owned());
            let message = response
                .headers()
                .get("grpc-message")
                .map(|v| v.to_str().unwrap().to_owned());
            let (status, message) = match (status, message) {
                (Some(status), Some(message)) => (status, message),
                // Trailers framed in the body.
                _ => {
                    let body = response.bytes().await.unwrap();
                    let trailers = std::str::from_utf8(&body[5..]).unwrap().to_owned();
                    let field = |name: &str| {
                        trailers
                            .split("\r\n")
                            .find_map(|line| line.strip_prefix(name))
                            .map(|value| value.trim().to_owned())
                            .unwrap_or_default()
                    };
                    (field("grpc-status:"), field("grpc-message:"))
                }
            };
            // gRPC percent-encodes the message (gRPC over HTTP/2, Responses);
            // of the probe's answers only the space needs it.
            let message = message.replace("%20", " ");
            seen(Code::from(status.parse::<i32>().unwrap()), &message)
        }
        Transport::Grpc => {
            let mut client = OperationServiceClient::new(
                Channel::from_shared(base.to_owned())
                    .unwrap()
                    .connect_lazy(),
            );
            let mut request = Request::new(GetOperationPeriodRequest {});
            for (name, value) in headers {
                request.metadata_mut().append(
                    tonic::metadata::MetadataKey::from_bytes(name.as_bytes()).unwrap(),
                    value.parse().unwrap(),
                );
            }
            match client.get_operation_period(request).await {
                Ok(_) => panic!("the probe always refuses"),
                Err(status) => seen(status.code(), status.message()),
            }
        }
    }
}

/// Bug prevented: a caller the server does not trust named any address in
/// `X-Forwarded-For` and chose the one every per-client count, lockout and
/// network rule keyed on. The actual peer is the client.
#[test]
fn an_untrusted_caller_cannot_name_another_address() {
    edge(&[("SID_EDGE_TRUSTED_PROXIES", "192.0.2.250")]);
    runtime().block_on(async {
        let base = http_port("127.0.0.1:0").await;
        for transport in TRANSPORTS {
            assert_eq!(
                probe(&base, transport, &[("x-forwarded-for", "203.0.113.9")]).await,
                Seen::Client("127.0.0.1".into()),
                "{transport:?}"
            );
        }
    });
}

/// A trusted proxy's chain is read as one list in wire order, every field
/// of it, from the right through the trusted hops; what a client put on
/// the left is not believed. Bug prevented: the first field's first entry,
/// which the client itself supplies, taken as the client.
#[test]
fn a_trusted_chain_names_the_first_untrusted_hop_from_the_right() {
    edge(&[("SID_EDGE_TRUSTED_PROXIES", "127.0.0.1, 10.0.0.7")]);
    runtime().block_on(async {
        let base = http_port("127.0.0.1:0").await;
        for transport in TRANSPORTS {
            assert_eq!(
                probe(
                    &base,
                    transport,
                    &[
                        ("x-forwarded-for", "198.51.100.1, 203.0.113.9"),
                        ("x-forwarded-for", "10.0.0.7"),
                    ],
                )
                .await,
                Seen::Client("203.0.113.9".into()),
                "{transport:?}"
            );
        }
    });
}

/// An IPv6 client behind a trusted proxy reached over IPv6.
#[test]
fn an_ipv6_client_resolves_through_an_ipv6_proxy() {
    edge(&[("SID_EDGE_TRUSTED_PROXIES", "::1")]);
    runtime().block_on(async {
        let base = http_port("[::1]:0").await;
        for transport in TRANSPORTS {
            assert_eq!(
                probe(&base, transport, &[("x-forwarded-for", "2001:db8::7")]).await,
                Seen::Client("2001:db8::7".into()),
                "{transport:?}"
            );
        }
    });
}

/// Bug prevented: a trusted report the server could not read became the
/// proxy's own address, which network rules exempt or every client shares.
/// A malformed hop the resolution needs is refused before any count.
#[test]
fn a_malformed_trusted_report_is_refused_not_replaced_by_the_proxy() {
    edge(&[("SID_EDGE_TRUSTED_PROXIES", "127.0.0.1")]);
    runtime().block_on(async {
        let base = http_port("127.0.0.1:0").await;
        for transport in TRANSPORTS {
            assert_eq!(
                probe(
                    &base,
                    transport,
                    &[("x-forwarded-for", "203.0.113.9, not-an-address")]
                )
                .await,
                Seen::Refused(Code::InvalidArgument),
                "{transport:?}"
            );
        }
    });
}

/// A reporter that resolved the client already sends exactly one address in
/// `X-Real-IP`; a list, a repeat or a disagreeing forwarding header is
/// refused, so no raw chain comes back in through another header.
#[test]
fn a_resolved_report_is_one_address_that_nothing_contradicts() {
    edge(&[
        ("SID_EDGE_TRUSTED_PROXIES", "127.0.0.1"),
        ("SID_EDGE_CLIENT_HEADER", "x-real-ip"),
    ]);
    runtime().block_on(async {
        let base = http_port("127.0.0.1:0").await;
        for transport in TRANSPORTS {
            assert_eq!(
                probe(&base, transport, &[("x-real-ip", "203.0.113.9")]).await,
                Seen::Client("203.0.113.9".into()),
                "{transport:?}"
            );
            for headers in [
                &[("x-real-ip", "203.0.113.9, 198.51.100.1")][..],
                &[("x-real-ip", "203.0.113.9"), ("x-real-ip", "198.51.100.1")][..],
                &[
                    ("x-real-ip", "203.0.113.9"),
                    ("x-forwarded-for", "198.51.100.1"),
                ][..],
            ] {
                assert_eq!(
                    probe(&base, transport, headers).await,
                    Seen::Refused(Code::InvalidArgument),
                    "{transport:?} {headers:?}"
                );
            }
        }
    });
}

/// Resolving the client address leaves every other header as the client
/// sent it: two `DPoP` headers both reach the service beside a trusted
/// chain, so the token endpoint and resource checks still refuse more than
/// one proof (RFC 9449 §4.3). Bug prevented: the edge's header handling
/// collapsing a repeated proof to one, which a consumer would accept.
#[test]
fn a_repeated_proof_reaches_the_service_behind_a_trusted_proxy() {
    edge(&[("SID_EDGE_TRUSTED_PROXIES", "127.0.0.1")]);
    runtime().block_on(async {
        let base = http_port("127.0.0.1:0").await;
        for transport in TRANSPORTS {
            assert_eq!(
                probe(
                    &base,
                    transport,
                    &[
                        ("x-forwarded-for", "203.0.113.9"),
                        ("dpop", "first.proof.value"),
                        ("dpop", "second.proof.value"),
                    ],
                )
                .await,
                Seen::Client("203.0.113.9 proofs 2".into()),
                "{transport:?}"
            );
        }
    });
}

/// The gRPC port takes its own trust: a direct caller there is the client
/// whatever it claims, and a proxy named for that port reports the client
/// the same way the HTTP port's does.
#[test]
fn the_grpc_port_resolves_by_its_own_trust() {
    runtime().block_on(async {
        let untrusted = grpc_port("127.0.0.1:0", "192.0.2.250").await;
        assert_eq!(
            probe(
                &untrusted,
                Transport::Grpc,
                &[("x-forwarded-for", "203.0.113.9")]
            )
            .await,
            Seen::Client("127.0.0.1".into())
        );
        let trusted = grpc_port("127.0.0.1:0", "127.0.0.1").await;
        assert_eq!(
            probe(
                &trusted,
                Transport::Grpc,
                &[("x-forwarded-for", "198.51.100.1, 203.0.113.9")],
            )
            .await,
            Seen::Client("203.0.113.9".into())
        );
        assert_eq!(
            probe(
                &trusted,
                Transport::Grpc,
                &[("x-forwarded-for", "203.0.113.9, not-an-address")]
            )
            .await,
            Seen::Refused(Code::InvalidArgument)
        );
    });
}
