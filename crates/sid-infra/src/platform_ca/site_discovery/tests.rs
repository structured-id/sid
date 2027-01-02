use std::net::SocketAddr;

use hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ProtocolConfig, ResolverConfig,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::{Message, OpCode, Query};
use hickory_resolver::proto::rr::Record;

use super::super::discovery::SystemBuilder;
use super::*;

fn srv(priority: u16, weight: u16, port: u16, target: &str) -> SRV {
    SRV::new(priority, weight, port, Name::from_ascii(target).unwrap())
}

fn hosts(site: PublishedSite) -> Vec<String> {
    match site {
        PublishedSite::At(listeners) => listeners.into_iter().map(|l| l.host).collect(),
        other => panic!("{other:?}"),
    }
}

// RFC 2782: a lower priority is tried first whatever its weight, and within
// one priority the draw falls on the record whose running weight reaches it,
// those of weight 0 standing first. Bug prevented: weights read as an order,
// or a record lost or repeated in the list.
#[test]
fn listeners_are_tried_by_priority_then_by_weight() {
    let records = || {
        vec![
            srv(20, 0, 443, "last.example."),
            srv(10, 30, 443, "light.example."),
            srv(10, 0, 443, "zero.example."),
            srv(10, 70, 443, "heavy.example."),
        ]
    };
    let order = |draws: &[u32]| {
        let mut draws = draws.iter().copied();
        hosts(published(records(), false, |sum| draws.next().unwrap().min(sum)).unwrap())
    };
    assert_eq!(
        order(&[0, 0, 0, 0]),
        [
            "zero.example",
            "light.example",
            "heavy.example",
            "last.example"
        ]
    );
    assert_eq!(
        order(&[31, 30, 0, 0]),
        [
            "heavy.example",
            "light.example",
            "zero.example",
            "last.example"
        ]
    );
}

// The sole target "." disables the service; beside a host, and a host
// without a port, the record contradicts itself. Bug prevented: a domain
// that refused the service reached by another route.
#[test]
fn a_disabled_service_is_not_an_absent_one() {
    let read = |records| published(records, true, |_| 0);
    assert_eq!(read(vec![srv(0, 0, 0, ".")]), Ok(PublishedSite::Disabled));
    for invalid in [
        vec![srv(0, 0, 0, "."), srv(0, 0, 443, "login.example.")],
        vec![srv(0, 0, 0, "login.example.")],
    ] {
        assert!(matches!(read(invalid), Err(SiteLookupError::Invalid(_))));
    }
    assert!(matches!(
        read(Vec::new()),
        Err(SiteLookupError::Unresolved(_))
    ));
}

// The record is looked up below the whole domain; an address or another
// spelling of a domain names none.
#[test]
fn the_record_is_below_the_whole_domain() {
    assert_eq!(
        record_name("mail.acme.example").ok(),
        Name::from_ascii("_structuredid._tcp.mail.acme.example.").ok()
    );
    for other in [
        "",
        "192.0.2.1",
        "[::1]",
        "Acme.example",
        "acme.example.",
        "a b",
    ] {
        assert_eq!(record_name(other), Err(SiteLookupError::NoName), "{other}");
    }
}

// Only a denial says there is no record (RFC 2308 §2). Bug prevented: a
// broken, refusing or silent name server read as "nothing published", which
// would send the invitation to another authority.
#[test]
fn only_a_denial_is_an_absence() {
    let none = |code| {
        NetError::from(hickory_resolver::net::NoRecords::new(
            Query::default(),
            code,
        ))
    };
    for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
        assert!(matches!(absence(none(code)), Ok(PublishedSite::NoRecord)));
    }
    for error in [
        none(ResponseCode::ServFail),
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)),
        NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)),
        NetError::Timeout,
        NetError::NoConnections,
        NetError::Truncated,
    ] {
        assert!(
            matches!(absence(error.clone()), Err(Unread::Failed(_))),
            "{error}"
        );
    }
    assert!(matches!(
        absence(NetError::Dns(DnsError::DnssecBogus)),
        Err(Unread::Bogus)
    ));
}

// A signed zone's denial counts only with its proof, one of a zone proven
// unsigned without any; a denial nobody could check leaves the question open
// (RFC 4033 §5). Bug prevented: a forged or unchecked "no such record"
// sending the invitation to another authority.
#[test]
fn an_unproven_denial_is_no_absence() {
    for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
        for proof in [Proof::Secure, Proof::Insecure] {
            assert!(matches!(denied(code, proof), Ok(true)), "{code} {proof}");
        }
        assert!(matches!(denied(code, Proof::Indeterminate), Ok(false)));
        assert!(matches!(denied(code, Proof::Bogus), Err(Unread::Bogus)));
    }
    assert!(matches!(
        denied(ResponseCode::ServFail, Proof::Secure),
        Ok(false)
    ));
}

// The host's own name is proven only where the whole way to the record is:
// an alias of an unsigned zone unproves it, and a failed or impossible check
// of any part states no host at all. Bug prevented: TLS checked for a name
// that whoever forged the alias chose.
#[test]
fn one_unproven_step_unproves_the_host_name() {
    let name = record_name("acme.example").unwrap();
    let behind = |alias: Proof, record: Proof| {
        let target = Name::from_ascii("_structuredid._tcp.sites.example.").unwrap();
        let mut cname = Record::from_rdata(
            name.clone(),
            60,
            RData::CNAME(hickory_resolver::proto::rr::rdata::CNAME(target.clone())),
        );
        cname.proof = alias;
        let mut served =
            Record::from_rdata(target, 60, RData::SRV(srv(0, 0, 443, "login.example.")));
        served.proof = record;
        let query = Query::query(name.clone(), RecordType::SRV);
        read(
            Ok(Lookup::new_with_max_ttl(query, [cname, served])),
            Signatures::Checked,
        )
    };
    for (alias, record, expected) in [
        (Proof::Secure, Proof::Secure, true),
        (Proof::Insecure, Proof::Secure, false),
        (Proof::Secure, Proof::Insecure, false),
    ] {
        let Ok(PublishedSite::At(listeners)) = behind(alias, record) else {
            panic!("{alias} {record}: no host");
        };
        assert_eq!(listeners[0].name_proven, expected, "{alias} {record}");
    }
    for (alias, record) in [(Proof::Bogus, Proof::Secure), (Proof::Secure, Proof::Bogus)] {
        assert!(matches!(behind(alias, record), Err(Unread::Bogus)));
    }
    for (alias, record) in [
        (Proof::Indeterminate, Proof::Secure),
        (Proof::Secure, Proof::Indeterminate),
    ] {
        assert!(matches!(behind(alias, record), Err(Unread::Failed(_))));
    }
}

/// A name server on loopback answering every SRV query with `answer` and
/// every other one with nothing, all unsigned and with `code`.
async fn name_server(code: ResponseCode, answer: Option<SRV>) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = Message::from_vec(&buffer[..length]) else {
                continue;
            };
            let mut response = Message::response(query.metadata.id, OpCode::Query);
            response.metadata.authoritative = true;
            response.metadata.response_code = code;
            for q in &query.queries {
                response.add_query(q.clone());
                if let (RecordType::SRV, Some(srv)) = (q.query_type(), &answer) {
                    response.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::SRV(srv.clone()),
                    ));
                }
            }
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    address
}

fn over(address: SocketAddr) -> SiteResolver {
    let builder = || -> SystemBuilder {
        let mut connection = ConnectionConfig::new(ProtocolConfig::Udp);
        connection.port = address.port();
        hickory_resolver::Resolver::builder_with_config(
            ResolverConfig::from_name_servers(vec![NameServerConfig::new(
                address.ip(),
                true,
                vec![connection],
            )]),
            TokioRuntimeProvider::default(),
        )
    };
    SiteResolver::from_builders(builder(), builder()).unwrap()
}

// The plain lookup, as a zone proven unsigned is read: the host is found and
// its name stays unproven, so TLS is checked for the domain itself.
#[tokio::test]
async fn an_unsigned_record_proves_no_host_name() {
    let address = name_server(
        ResponseCode::NoError,
        Some(srv(0, 0, 8443, "Login.Acme.example.")),
    )
    .await;
    let name = record_name("acme.example").unwrap();
    let answer = over(address).plain.lookup(name, RecordType::SRV).await;
    let Ok(site) = read(answer, Signatures::NoneReach) else {
        panic!("the record was not read");
    };
    assert_eq!(
        site,
        PublishedSite::At(vec![Listener {
            host: "login.acme.example".into(),
            port: 8443,
            name_proven: false,
        }])
    );
}

// An answer whose place in the chain of trust nobody can prove, and a name
// server that fails, leave the question open: neither a host nor an absence.
#[tokio::test]
async fn an_unprovable_answer_and_a_failing_server_stay_unresolved() {
    for (code, answer) in [
        (
            ResponseCode::NoError,
            Some(srv(0, 0, 443, "login.acme.example.")),
        ),
        (ResponseCode::NoError, None),
        (ResponseCode::ServFail, None),
    ] {
        let site = over(name_server(code, answer).await)
            .site_of("acme.example")
            .await;
        assert!(
            matches!(site, Err(SiteLookupError::Unresolved(_))),
            "{code:?}: {site:?}"
        );
    }
}
