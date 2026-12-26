use super::*;
use crate::grpc_error::ErrorReason;
use crate::peer::tests::{Encoded, HANDLE, Installation, stated};
use sid_proto::sid::v1::{PlatformCa, PlatformCaState};

/// The publication of the installation whose issuer is `issuer`.
fn publication(issuer: &str) -> PlatformCaPublication {
    let endpoint = format!("{issuer}{PUBLICATION_PATH}").parse().unwrap();
    PlatformCaPublication::new(endpoint, &Peers::default()).unwrap()
}

#[path = "../../build_platform.rs"]
mod build_platform;

/// The build asks the same publication the installation later refreshes
/// from, whether or not the origin was written with a trailing slash.
/// Bug prevented: an origin ending in `/` asked at `//.well-known/...`,
/// where a platform answers 404 or its page and the build carries no set.
#[test]
fn the_build_asks_the_published_path() {
    for origin in ["https://sid.example.com", "https://sid.example.com/"] {
        assert_eq!(
            build_platform::publication_of(origin),
            publication_of(origin).unwrap().as_str()
        );
    }
}

/// Only a 200 with the publication's JSON is a set to carry; a 200 with
/// anything else is a platform that publishes none yet; any other status
/// stops the build.
/// Bug prevented: a redirect's JSON error body compiled in as the platform
/// CA set, giving a binary that fails at start.
#[test]
fn only_an_ok_json_answer_is_a_set() {
    use build_platform::{Answer, answer};
    assert_eq!(answer("200", "application/json"), Ok(Answer::Set));
    assert_eq!(
        answer("200", "application/json; charset=utf-8"),
        Ok(Answer::Set)
    );
    assert_eq!(answer("200", "text/html"), Ok(Answer::NoSetYet));
    assert_eq!(answer("200", ""), Ok(Answer::NoSetYet));
    for status in ["302", "301", "204", "000"] {
        assert!(answer(status, "application/json").is_err(), "{status}");
    }
}

/// The one flag of a local publication selects the platform: off is
/// production, on is the development platform, absent is no platform. Both
/// origins are ones a build can name, and an origin given beside the flag
/// must be the one the flag selects.
/// Bug prevented: a closed test build signing its site in to production, a
/// flag left unset inventing a platform, or a build naming two platforms.
#[test]
fn the_dev_flag_selects_the_platform() {
    use build_platform::{DEVELOPMENT, PRODUCTION, selected};
    assert_eq!(selected(None, None).unwrap(), None);
    assert_eq!(
        selected(None, Some("false")).unwrap().as_deref(),
        Some(PRODUCTION)
    );
    assert_eq!(
        selected(None, Some("true")).unwrap().as_deref(),
        Some(DEVELOPMENT)
    );
    // The platforms the flag selects between are the ones the crate names.
    assert_eq!(PLATFORMS, [PRODUCTION, DEVELOPMENT]);
    for origin in [PRODUCTION, DEVELOPMENT] {
        let host = url::Url::parse(origin)
            .unwrap()
            .host_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            publication_of(origin).unwrap().as_str(),
            format!("https://{host}/.well-known/sid-ca/index.json")
        );
    }
    // An official build names the origin itself, with or without the flag.
    assert_eq!(
        selected(Some("https://sid.example.com"), None)
            .unwrap()
            .as_deref(),
        Some("https://sid.example.com")
    );
    assert_eq!(
        selected(Some(DEVELOPMENT), Some("true"))
            .unwrap()
            .as_deref(),
        Some(DEVELOPMENT)
    );
    assert!(selected(Some(PRODUCTION), Some("true")).is_err());
    assert!(selected(Some(DEVELOPMENT), Some("false")).is_err());
    for other in ["1", "yes", "TRUE", "dev"] {
        assert!(selected(None, Some(other)).is_err(), "{other}");
    }
}

/// The platform a build names is its public https origin, and its
/// publication is the published path below it. Anything else a build could
/// be given (plain http, a path, a query, credentials, text that is no URL)
/// names no platform. Bug prevented: a build asking some other address, or
/// an unprotected one, for the certificates it will trust.
#[test]
fn a_build_names_its_platform_by_origin() {
    for platform in ["https://sid.example.com", "https://sid.example.com/"] {
        assert_eq!(
            publication_of(platform).unwrap().as_str(),
            "https://sid.example.com/.well-known/sid-ca/index.json"
        );
    }
    for other in [
        "http://sid.example.com",
        "https://sid.example.com/platform",
        "https://sid.example.com/?a=1",
        "https://sid.example.com/#f",
        "https://u:p@sid.example.com",
        "sid.example.com",
        "",
    ] {
        assert!(
            matches!(publication_of(other), Err(PublicationError::NotHttps)),
            "{other}"
        );
    }
}

fn published() -> PlatformCas {
    PlatformCas {
        revision: 6,
        generations: vec![
            PlatformCa {
                generation: 2,
                certificate: vec![2; 600],
                state: PlatformCaState::Active as i32,
                overlap_end: None,
            },
            PlatformCa {
                generation: 1,
                certificate: vec![1; 600],
                state: PlatformCaState::VerificationOnly as i32,
                overlap_end: Some(prost_types::Timestamp {
                    seconds: 1_900_000_000,
                    nanos: 0,
                }),
            },
        ],
        roots: vec![vec![9; 400]],
        issued_at: Some(prost_types::Timestamp {
            seconds: 1_800_000_000,
            nanos: 0,
        }),
        next_update: Some(prost_types::Timestamp {
            seconds: 1_800_003_600,
            nanos: 0,
        }),
    }
}

/// What a build carries is the platform's publication as it was fetched:
/// it states the same set the publication states. A build that carries
/// nothing states none, and a file that is no publication (a site's HTML
/// page answered at that address) is refused rather than read as no set.
/// Bug prevented: a delivery going out with a platform named and nothing to
/// verify under, unnoticed.
#[test]
fn a_build_carries_the_publication_it_fetched() {
    let message = publication_message().unwrap();
    let dynamic =
        prost_reflect::DynamicMessage::decode(message, published().encode_to_vec().as_slice())
            .unwrap();
    let body = serde_json::to_vec(&dynamic).unwrap();
    assert_eq!(carried(&body).unwrap(), Some(set_of(published()).unwrap()));
    assert_eq!(carried(b"").unwrap(), None);
    for other in [
        &b"<!doctype html><html></html>"[..],
        b"{\"revision\":",
        b"{\"revision\":\"6\",\"unknownField\":1}",
        b"{\"revision\":\"six\"}",
        b"{\"revision\":\"6\"} {}",
    ] {
        assert!(
            matches!(carried(other), Err(PublicationError::Malformed(_))),
            "{}",
            String::from_utf8_lossy(other)
        );
    }
    let oversized = vec![b' '; MAX_ANSWER + 1];
    assert!(matches!(
        carried(&oversized),
        Err(PublicationError::TooLarge)
    ));
}

/// Whatever this very build carries reads as a set with at least one
/// generation, or the build carries nothing. In a build made for a platform
/// this is the check that the fetched publication is one.
#[test]
fn what_this_build_carries_is_a_set() {
    let platform = build_platform().unwrap();
    let carried = build_platform_cas().unwrap();
    // The run's record of which platform this very build was made for.
    eprintln!(
        "build platform: {}; publication: {}; site admissions: {}; carried generations: {}",
        platform.as_ref().map_or("none", |p| p.as_str()),
        build_publication()
            .unwrap()
            .as_ref()
            .map_or("none", |p| p.as_str()),
        site_admission::PlatformAdmissions::of_build(&Peers::default())
            .unwrap()
            .as_ref()
            .map_or("none", |p| p.platform().as_str()),
        carried.as_ref().map_or(0, |set| set.generations.len()),
    );
    if let Some(set) = carried {
        assert!(!set.generations.is_empty());
        assert!(platform.is_some());
    }
}

/// The DER bytes the test publication serves as generation 2's CRL.
const SERVED_CRL: &[u8] = &[0x30, 0x82, 0xff, 0x00, 0x7f];

// The set and each generation's list are asked of the installation the
// publication's address names, within its issuer's scope, and read as it
// answered them; a generation it has none for is its refusal. Bug prevented:
// an organization of a shared host read at the host's root, or a list
// altered on its way to the holder that authenticates it.
#[tokio::test]
async fn the_served_publication_reads_back() {
    let served = Installation::answering(|call| {
        if call.path.ends_with("/GetPlatformCas") {
            return Ok(Encoded::of(&published()));
        }
        match call.message::<GetPlatformCaCrlRequest>().generation {
            2 => Ok(Encoded::of(&sid_proto::google::api::HttpBody {
                content_type: "application/pkix-crl".into(),
                data: SERVED_CRL.to_vec(),
                extensions: vec![],
            })),
            _ => Err(stated(ErrorReason::ResourceNotFound)),
        }
    })
    .await;
    for (issuer, below, handle) in [
        (served.issuer(), format!("/i/{HANDLE}/api/"), HANDLE),
        (served.origin.clone(), "/".to_owned(), ""),
    ] {
        let publication = publication(&issuer);
        assert_eq!(publication.fetch().await.unwrap(), published());
        let call = served.calls().pop().unwrap();
        assert_eq!(
            call.path,
            format!("{below}sid.v1.federation.PlatformCaService/GetPlatformCas")
        );
        assert_eq!(
            call.message::<GetPlatformCasRequest>().issuer_handle,
            handle
        );

        assert_eq!(publication.fetch_crl(2).await.unwrap(), SERVED_CRL);
        let call = served.calls().pop().unwrap();
        assert_eq!(
            call.path,
            format!("{below}sid.v1.federation.PlatformCaService/GetPlatformCaCrl")
        );
        assert_eq!(
            call.message::<GetPlatformCaCrlRequest>().issuer_handle,
            handle
        );
        assert!(matches!(
            publication.fetch_crl(7).await,
            Err(PublicationError::Call(CallFailure::Refused { .. }))
        ));
    }
}

// An installation's publication keeps its issuer's scope: an issuer at a
// path of a shared host publishes, and serves each generation's list,
// below that path, and one at the root of its host at the host's own
// path. Bug prevented: an organization of a shared host read at the host's
// root, so its index and lists were another installation's or none.
#[test]
fn a_publication_keeps_its_issuers_scope() {
    let scoped = publication_at(
        &url::Url::parse("https://hosted.sid.example.com/i/0123456789abcdef").unwrap(),
    )
    .unwrap();
    assert_eq!(
        scoped.as_str(),
        "https://hosted.sid.example.com/i/0123456789abcdef/.well-known/sid-ca/index.json"
    );
    let rooted = publication_at(&url::Url::parse("https://sid.example.com").unwrap()).unwrap();
    assert_eq!(
        rooted.as_str(),
        "https://sid.example.com/.well-known/sid-ca/index.json"
    );
    for refused in [
        "http://hosted.sid.example.com/i/0123456789abcdef",
        "https://hosted.sid.example.com/i/x?y=1",
        "https://user@hosted.sid.example.com/i/x",
    ] {
        assert!(
            publication_at(&url::Url::parse(refused).unwrap()).is_err(),
            "{refused}"
        );
    }
}

// Only a publication's address, protected on its way, is asked.
#[tokio::test]
async fn only_a_publications_protected_address_is_asked() {
    let at = |endpoint: &str| {
        PlatformCaPublication::new(endpoint.parse().unwrap(), &Peers::default()).map(|_| ())
    };
    assert!(matches!(
        at("http://platform.sid.example.com/.well-known/sid-ca/index.json"),
        Err(PublicationError::Peer(PeerError::Address(_)))
    ));
    for other in [
        "https://platform.sid.example.com",
        "https://platform.sid.example.com/.well-known/sid-ca/index.json?a=1",
        "https://platform.sid.example.com/.well-known/sid-ca/2/crl",
    ] {
        assert!(
            matches!(at(other), Err(PublicationError::NotAPublication(_))),
            "{other}"
        );
    }
}

// An installation that does not answer, or answers more than a set can be,
// leaves the holder with what it has.
#[tokio::test]
async fn no_set_is_read_from_a_failed_or_oversized_answer() {
    let away =
        Installation::answering(|_| Err::<PlatformCas, _>(tonic::Status::unavailable("away")))
            .await;
    let oversized = Installation::answering(|_| {
        Ok(PlatformCas {
            roots: vec![vec![0; MAX_ANSWER]],
            ..published()
        })
    })
    .await;
    for origin in [away.origin, oversized.origin] {
        assert!(matches!(
            publication(&origin).fetch().await,
            Err(PublicationError::Call(CallFailure::Uncertain(_)))
        ));
    }
}

// A published message reads to the set its holder applies: states by their
// meaning, an overlap end and the times in seconds. Bug prevented: an
// unknown state or a missing freshness time read as some default, so a
// holder would apply a set that never said it.
#[test]
fn a_published_message_states_the_set() {
    use sid_plugin::platform_ca as held;
    let set = set_of(published()).unwrap();
    assert_eq!(set.revision, 6);
    assert_eq!(
        (set.issued_at, set.next_update),
        (1_800_000_000, 1_800_003_600)
    );
    assert_eq!(
        set.generations,
        vec![
            held::PlatformCa {
                generation: 2,
                certificate: vec![2; 600],
                state: held::PlatformCaState::Active,
                overlap_end: None,
            },
            held::PlatformCa {
                generation: 1,
                certificate: vec![1; 600],
                state: held::PlatformCaState::VerificationOnly,
                overlap_end: Some(1_900_000_000),
            },
        ]
    );

    let mut stateless = published();
    stateless.generations[0].state = 0;
    assert_eq!(set_of(stateless).unwrap_err().field, "generations.state");
    let mut undated = published();
    undated.next_update = None;
    assert_eq!(set_of(undated).unwrap_err().field, "next_update");
}

// Discovery records never replace the publication: whatever they say of a
// fetched set (announce it, name another, or fail to resolve), the set taken
// is the one the configured endpoint answered. Bug prevented: a DNS failure
// or mismatch stopping the refresh, or DNS content standing in for the set.
#[test]
fn discovery_only_qualifies_the_fetched_set() {
    let endpoint: url::Url = "https://platform.sid.example.com/.well-known/sid-ca/index.json"
        .parse()
        .unwrap();
    let expected = set_of(published()).unwrap();
    // The record announcing `generation` with `certificate` at the endpoint.
    let announced = |generation: u32, certificate: &[u8]| {
        use sha2::Digest;
        discovery::DiscoveryRecord {
            generation,
            algorithms: vec![
                discovery::KeyAlgorithm::EcdsaP256,
                discovery::KeyAlgorithm::MlDsa65,
            ],
            fingerprint: sha2::Sha256::digest(certificate).into(),
            publication: endpoint.clone(),
        }
    };
    // Both anchoring generations of the published set, exactly.
    let exact = vec![announced(2, &[2; 600]), announced(1, &[1; 600])];
    for (records, step) in [
        (None, RefreshStep::Publication),
        // A set the secure records announce exactly is taken on the DNS step.
        (Some(Ok(exact)), RefreshStep::Discovery),
        // Records that cannot be read, name no generation, or announce
        // another certificate reject the DNS candidate: the HTTPS
        // publication still supplies the set.
        (Some(Err("NXDOMAIN".to_owned())), RefreshStep::Publication),
        (Some(Ok(Vec::new())), RefreshStep::Publication),
        (
            Some(Ok(vec![
                announced(2, b"another certificate"),
                announced(1, &[1; 600]),
            ])),
            RefreshStep::Publication,
        ),
    ] {
        assert_eq!(
            PublishedPlatformCas::taken(published(), records, &endpoint).unwrap(),
            (expected.clone(), step)
        );
    }
}

/// Discovery records answering with `answer`, counting the reads.
struct Discovery {
    answer: Result<Vec<discovery::DiscoveryRecord>, String>,
    reads: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl DiscoverySource for Discovery {
    async fn records(&self, _: &url::Url) -> Result<Vec<discovery::DiscoveryRecord>, String> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.answer.clone()
    }
}

// The source reads the records once beside each fetch, and a publication it
// cannot reach fails the fetch whatever the records say: DNS never supplies
// a set.
#[tokio::test]
async fn the_records_are_read_beside_the_fetch_and_never_replace_it() {
    let discovery = std::sync::Arc::new(Discovery {
        answer: Ok(Vec::new()),
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let source = PublishedPlatformCas::new(&Peers::default()).with_discovery(discovery.clone());
    let endpoint: url::Url = format!("{}{PUBLICATION_PATH}", crate::peer::tests::nobody().await)
        .parse()
        .unwrap();
    assert!(source.fetch(&endpoint).await.is_err());
    assert_eq!(discovery.reads.load(std::sync::atomic::Ordering::SeqCst), 1);
}
