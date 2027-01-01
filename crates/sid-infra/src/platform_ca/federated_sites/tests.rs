use std::sync::Arc;

use parking_lot::Mutex;
use sid_proto::sid::v1::federation::FindSiteResponse;
use sid_proto::sid::v1::federation::site_lookup_service_server::{
    SiteLookupService, SiteLookupServiceServer,
};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};

use super::*;
use crate::grpc_error::{ApiError, ErrorReason};

const DOMAIN: &str = "acme.example";

/// What a host answers every lookup with.
type Answer = Result<FindSiteResponse, ErrorReason>;

/// The lookup of one host, keeping the domain and authority of each call.
struct Lookup {
    answer: Answer,
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

#[tonic::async_trait]
impl SiteLookupService for Lookup {
    async fn find_site(
        &self,
        request: Request<FindSiteRequest>,
    ) -> Result<Response<FindSiteResponse>, Status> {
        let authority = request
            .extensions()
            .get::<http::uri::Authority>()
            .map(ToString::to_string)
            .unwrap_or_default();
        self.calls
            .lock()
            .push((request.into_inner().domain, authority));
        self.answer
            .clone()
            .map(Response::new)
            .map_err(|reason| ApiError::new(reason, "refused").into())
    }
}

/// A host on the loopback with a TLS certificate for one name.
struct Host {
    port: u16,
    root: Certificate,
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

impl Host {
    async fn named(name: &str, answer: Answer) -> Self {
        // The process's provider, for the hosts and the calls alike; a second
        // host finds it installed.
        let _ = sid_crypto::tls::aws_lc::provider().install_default();
        let identity = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        let calls = Arc::<Mutex<Vec<_>>>::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let lookup = SiteLookupServiceServer::new(Lookup {
            answer,
            calls: calls.clone(),
        });
        // The authority the call was sent under, as a shared host's dispatch
        // would read it.
        let routed = tower::ServiceBuilder::new()
            .map_request(|mut request: http::Request<tonic::body::Body>| {
                if let Some(authority) = request.uri().authority().cloned() {
                    request.extensions_mut().insert(authority);
                }
                request
            })
            .service(lookup);
        let server = Server::builder()
            .tls_config(ServerTlsConfig::new().identity(Identity::from_pem(
                identity.cert.pem(),
                identity.signing_key.serialize_pem(),
            )))
            .unwrap()
            .add_service(Named(routed));
        tokio::spawn(
            server.serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );
        Self {
            port,
            root: Certificate::from_pem(identity.cert.pem()),
            calls,
        }
    }

    fn listener(&self, name_proven: bool) -> Listener {
        Listener {
            host: "localhost".into(),
            port: self.port,
            name_proven,
        }
    }
}

/// `S` as the lookup service, whatever wraps it.
#[derive(Clone)]
struct Named<S>(S);

impl<S> tonic::server::NamedService for Named<S> {
    const NAME: &'static str = "sid.v1.federation.SiteLookupService";
}

impl<S, B> tower::Service<http::Request<B>> for Named<S>
where
    S: tower::Service<http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        self.0.call(request)
    }
}

fn site() -> FindSiteResponse {
    FindSiteResponse {
        mount: "https://login.acme.example/i/0123456789abcdef0123456789abcdef".into(),
        certificate: vec![1],
        chain: vec![vec![2]],
    }
}

fn answered() -> DomainSite {
    let FindSiteResponse {
        mount,
        certificate,
        chain,
    } = site();
    DomainSite::Answered(AnsweredSite {
        mount,
        certificate,
        chain,
    })
}

/// Connections trusting the certificates of `hosts`.
fn trusting(hosts: &[&Host]) -> Peers {
    let mut peers = Peers::default();
    peers.trusted = hosts.iter().map(|host| host.root.clone()).collect();
    peers
}

// A host another name leads to is asked as the domain and must prove to be
// the domain; only the domain is sent. A host proving merely its own name is
// asked nothing, unless DNSSEC proves the domain's owner named it. Bug
// prevented: whoever can forge an unsigned record receiving the domain's
// invitations at a host of their own.
#[tokio::test]
async fn a_host_answers_only_as_the_domain_or_a_proven_name() {
    let host = Host::named(DOMAIN, Ok(site())).await;
    let found = ask(&trusting(&[&host]), DOMAIN, &[host.listener(false)]).await;
    assert_eq!(found, Ok(answered()));
    assert_eq!(
        *host.calls.lock(),
        [(DOMAIN.to_owned(), format!("{DOMAIN}:{}", host.port))]
    );

    let own = Host::named("localhost", Ok(site())).await;
    let peers = trusting(&[&own]);
    let refused = ask(&peers, DOMAIN, &[own.listener(false)]).await;
    assert!(
        matches!(refused, Err(SiteLookupError::Unavailable(_))),
        "{refused:?}"
    );
    assert!(own.calls.lock().is_empty(), "asked before it was proven");
    let found = ask(&peers, DOMAIN, &[own.listener(true)]).await;
    assert_eq!(found, Ok(answered()));
}

// A host that does not answer leaves the next one to be asked; one that
// decided ends the lookup, and no host at all is a failure to repeat, never
// an absent site. Bug prevented: a backup host overruling the first one's
// refusal, or an outage read as a domain without a site.
#[tokio::test]
async fn the_next_host_is_asked_only_when_one_is_away() {
    let gone = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        Listener {
            host: "localhost".into(),
            port: listener.local_addr().unwrap().port(),
            name_proven: false,
        }
    };
    let refusing = Host::named(DOMAIN, Err(ErrorReason::InvalidState)).await;
    let serving = Host::named(DOMAIN, Ok(site())).await;
    let peers = trusting(&[&refusing, &serving]);

    let found = ask(&peers, DOMAIN, &[gone.clone(), serving.listener(false)]).await;
    assert_eq!(found, Ok(answered()));
    serving.calls.lock().clear();

    let listeners = [refusing.listener(false), serving.listener(false)];
    let refused = ask(&peers, DOMAIN, &listeners).await;
    assert!(
        matches!(refused, Err(SiteLookupError::Refused(_))),
        "{refused:?}"
    );
    assert!(serving.calls.lock().is_empty());

    for listeners in [vec![gone], Vec::new()] {
        let away = ask(&peers, DOMAIN, &listeners).await;
        assert!(
            matches!(away, Err(SiteLookupError::Unavailable(_))),
            "{away:?}"
        );
    }
}
