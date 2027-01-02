// SPDX-License-Identifier: AGPL-3.0-only
//! The client of the platform's public CA publication
//! (`sid.v1.federation.PlatformCaService`): the admitted platform CA set as
//! the platform last published it, asked of the installation whose
//! publication the deployment configured.
//!
//! The publication is named by its public address
//! (`{issuer}/.well-known/sid-ca/index.json`), which the platform's
//! discovery records name too; the installation itself is called over native
//! gRPC. The client transports and decodes, and takes no address from what it
//! receives. Whether the set is admitted (its revision, narrowing and
//! withdrawal) is decided by the holder that applies it.

use prost::Message;
use sid_plugin::platform_ca::{PlatformCa, PlatformCaSet, PlatformCaSource, PlatformCaState};
use sid_proto::sid::v1::federation::platform_ca_service_client::PlatformCaServiceClient;
use sid_proto::sid::v1::{GetPlatformCaCrlRequest, GetPlatformCasRequest, PlatformCas};

use crate::deadline::IssuerChannel;
use crate::peer::{CallFailure, MAX_ANSWER, Peer, PeerError, Peers, failure};

pub mod claim_freshness;
pub mod discovery;
#[cfg(feature = "platform-ca-dns")]
pub mod federated_sites;
pub mod invitation_notice;
pub mod registration_invitation;
pub mod site_admission;
#[cfg(feature = "platform-ca-dns")]
pub mod site_discovery;

/// The proto file the publication's message is defined in.
const PUBLICATION_FILE: &str = sid_proto::PLATFORM_CA_PROTO;
/// The publication's message.
const MESSAGE: &str = "sid.v1.federation.PlatformCas";

/// The platform this build was made for: the origin of its public site,
/// fixed by the build script from what the builder gave (the origin in
/// `SID_BUILD_PLATFORM`, or the flag `SID_BUILD_PLATFORM_DEV` of a local
/// publication). The installation asks that platform, and no other, for the
/// admitted platform CA set and tells it, and no other, whom its site
/// admits. A build given neither names no platform.
const BUILD_PLATFORM: Option<&str> = option_env!("SID_BUILD_PLATFORM");

/// The public origins of the StructuredID platforms: production and the
/// development platform, the two the flag of a local publication selects
/// between. A site is registered at each separately.
pub const PLATFORMS: [&str; 2] = ["https://structured.id", "https://dev.structured.id"];

/// Where a platform publishes its admitted CA set, below its origin.
const PUBLICATION_PATH: &str = "/.well-known/sid-ca/index.json";

/// The publication of the platform this build was made for; `None` for a
/// build made for none, which then verifies no identity under a platform
/// set until one is supplied to its store otherwise.
pub fn build_publication() -> Result<Option<url::Url>, PublicationError> {
    build_platform()?
        .map(|origin| publication_of(origin.as_str()))
        .transpose()
}

/// The publication of the platform whose public origin is `platform`: an
/// `https` origin, nothing after its authority.
fn publication_of(platform: &str) -> Result<url::Url, PublicationError> {
    platform_origin(platform)?
        .join(PUBLICATION_PATH)
        .map_err(|_| PublicationError::NotHttps)
}

/// The public origin of the platform this build was made for; `None` for a
/// build made for none. An `https` origin, nothing after its authority.
pub fn build_platform() -> Result<Option<url::Url>, PublicationError> {
    // A build argument left empty is one not given.
    BUILD_PLATFORM
        .filter(|platform| !platform.is_empty())
        .map(platform_origin)
        .transpose()
}

/// The platform CA set this build carries: the publication of its platform
/// as the build that made it fetched it (see the crate's build script).
/// Empty for a build made for no platform.
const BUILD_PLATFORM_CAS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/platform_cas.json"));

/// The platform CA set this build carries, for its holder to apply at
/// start: the installation then verifies under it with no network, and the
/// publication only brings a newer one sooner than the next build. Only
/// decoded here: the holder checks and applies it under the store's rules,
/// so it never brings back a generation a newer held set withdrew. `None`
/// for a build made for no platform.
pub fn build_platform_cas() -> Result<Option<PlatformCaSet>, PublicationError> {
    carried(BUILD_PLATFORM_CAS)
}

/// The set the carried publication `body` states; none when nothing is
/// carried.
fn carried(body: &[u8]) -> Result<Option<PlatformCaSet>, PublicationError> {
    if body.is_empty() {
        return Ok(None);
    }
    if body.len() > MAX_ANSWER {
        return Err(PublicationError::TooLarge);
    }
    let wire = decode(&publication_message()?, body)?;
    set_of(wire)
        .map(Some)
        .map_err(|e| PublicationError::Malformed(e.to_string()))
}

/// The descriptor of the publication's message.
fn publication_message() -> Result<prost_reflect::MessageDescriptor, PublicationError> {
    let pool = prost_reflect::DescriptorPool::decode(
        sid_proto::descriptor_set_of(|file| file == PUBLICATION_FILE).as_slice(),
    )
    .map_err(|e| PublicationError::Malformed(e.to_string()))?;
    pool.get_message_by_name(MESSAGE)
        .ok_or_else(|| PublicationError::Malformed(format!("no {MESSAGE} descriptor")))
}

/// The publication's JSON `body` read as its message, by the proto3 JSON
/// mapping the transcoder writes it with.
fn decode(
    message: &prost_reflect::MessageDescriptor,
    body: &[u8],
) -> Result<PlatformCas, PublicationError> {
    let mut json = serde_json::Deserializer::from_slice(body);
    let message = prost_reflect::DynamicMessage::deserialize(message.clone(), &mut json)
        .map_err(|e| PublicationError::Malformed(e.to_string()))?;
    json.end()
        .map_err(|e| PublicationError::Malformed(e.to_string()))?;
    PlatformCas::decode(message.encode_to_vec().as_slice())
        .map_err(|e| PublicationError::Malformed(e.to_string()))
}

/// `platform` read as a platform's public origin: an `https` origin,
/// nothing after its authority.
fn platform_origin(platform: &str) -> Result<url::Url, PublicationError> {
    let origin = url::Url::parse(platform).map_err(|_| PublicationError::NotHttps)?;
    let bare = origin.scheme() == "https"
        && origin.host_str().is_some()
        && matches!(origin.path(), "" | "/")
        && origin.query().is_none()
        && origin.fragment().is_none()
        && origin.username().is_empty()
        && origin.password().is_none();
    if !bare {
        return Err(PublicationError::NotHttps);
    }
    Ok(origin)
}

/// The publication of the installation whose issuer is `issuer`, within
/// that issuer's own scope: the publication path below the issuer's path,
/// so an issuer at `https://host/i/{handle}` publishes at
/// `https://host/i/{handle}/.well-known/sid-ca/index.json` and one at the
/// root of its host at the host's own path. A shared host's other
/// installations are never read in its place.
pub fn publication_at(issuer: &url::Url) -> Result<url::Url, PublicationError> {
    if issuer.scheme() != "https"
        || issuer.host_str().is_none()
        || issuer.query().is_some()
        || issuer.fragment().is_some()
        || !issuer.username().is_empty()
        || issuer.password().is_some()
    {
        return Err(PublicationError::NotHttps);
    }
    let mut scope = issuer.clone();
    if !scope.path().ends_with('/') {
        let scoped = format!("{}/", scope.path());
        scope.set_path(&scoped);
    }
    scope
        .join(PUBLICATION_PATH.trim_start_matches('/'))
        .map_err(|_| PublicationError::NotHttps)
}

/// Why the publication was not read.
#[derive(Debug, thiserror::Error)]
pub enum PublicationError {
    /// The configured endpoint is not an HTTPS URL.
    #[error("the platform CA publication endpoint must be an https URL")]
    NotHttps,
    /// The configured endpoint is not a publication's address.
    #[error("{0} is not the address of a platform CA publication")]
    NotAPublication(url::Url),
    /// The publishing installation cannot be called.
    #[error("the platform CA publication: {0}")]
    Peer(#[from] PeerError),
    /// The publishing installation did not answer with it.
    #[error("the platform CA publication was not answered: {0}")]
    Call(CallFailure),
    /// The set this build carries is larger than [`MAX_ANSWER`].
    #[error("the platform CA publication is larger than {MAX_ANSWER} bytes")]
    TooLarge,
    /// What is carried is not the publication's JSON.
    #[error("the platform CA publication is malformed: {0}")]
    Malformed(String),
}

/// The platform CA publication at one configured endpoint: that address
/// names the publishing installation, which is asked over native gRPC.
#[derive(Debug)]
pub struct PlatformCaPublication {
    endpoint: url::Url,
    peer: Peer,
}

impl PlatformCaPublication {
    /// The publication at `endpoint`, called over `peers`.
    pub fn new(endpoint: url::Url, peers: &Peers) -> Result<Self, PublicationError> {
        let peer = match endpoint.as_str().strip_suffix(PUBLICATION_PATH) {
            Some(issuer) => peers.at(issuer)?,
            None => return Err(PublicationError::NotAPublication(endpoint)),
        };
        Ok(Self { endpoint, peer })
    }

    /// The configured endpoint.
    pub fn endpoint(&self) -> &url::Url {
        &self.endpoint
    }

    fn client(&self) -> PlatformCaServiceClient<IssuerChannel> {
        PlatformCaServiceClient::with_origin(self.peer.channel(), self.peer.origin())
            .max_decoding_message_size(MAX_ANSWER)
    }

    /// Fetch the publication: the set as the platform last published it.
    pub async fn fetch(&self) -> Result<PlatformCas, PublicationError> {
        self.client()
            .get_platform_cas(GetPlatformCasRequest {
                issuer_handle: self.peer.issuer_handle(),
            })
            .await
            .map(tonic::Response::into_inner)
            .map_err(|status| PublicationError::Call(failure(&status)))
    }

    /// Fetch the current CRL (DER) of generation `generation`, served apart
    /// from the set. Only transported: its holder authenticates it.
    pub async fn fetch_crl(&self, generation: u32) -> Result<Vec<u8>, PublicationError> {
        self.client()
            .get_platform_ca_crl(GetPlatformCaCrlRequest {
                generation,
                issuer_handle: self.peer.issuer_handle(),
            })
            .await
            .map(|crl| crl.into_inner().data)
            .map_err(|status| PublicationError::Call(failure(&status)))
    }
}

/// Why a published message states no set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{field}: expected {reason}")]
pub struct WireError {
    pub field: &'static str,
    pub reason: &'static str,
}

/// The set a `PlatformCas` message states, as pushed by a managing service
/// or read from the publication. Only decoded: its holder checks it.
pub fn set_of(wire: PlatformCas) -> Result<PlatformCaSet, WireError> {
    use sid_proto::sid::v1::PlatformCaState as Wire;
    let generations = wire
        .generations
        .into_iter()
        .map(|g| {
            let state = match Wire::try_from(g.state) {
                Ok(Wire::Active) => PlatformCaState::Active,
                Ok(Wire::VerificationOnly) => PlatformCaState::VerificationOnly,
                Ok(Wire::Withdrawn) => PlatformCaState::Withdrawn,
                _ => {
                    return Err(WireError {
                        field: "generations.state",
                        reason: "active, verification-only or withdrawn",
                    });
                }
            };
            Ok(PlatformCa {
                generation: g.generation,
                certificate: g.certificate,
                state,
                overlap_end: g.overlap_end.map(|t| t.seconds),
            })
        })
        .collect::<Result<Vec<_>, WireError>>()?;
    let seconds = |field: &'static str, seconds: Option<i64>| {
        seconds.ok_or(WireError {
            field,
            reason: "a timestamp",
        })
    };
    Ok(PlatformCaSet {
        revision: wire.revision,
        generations,
        issued_at: seconds("issued_at", wire.issued_at.map(|t| t.seconds))?,
        next_update: seconds("next_update", wire.next_update.map(|t| t.seconds))?,
    })
}

/// The platform's records for a publication, read from a secure answer.
#[async_trait::async_trait]
pub trait DiscoverySource: Send + Sync {
    async fn records(
        &self,
        publication: &url::Url,
    ) -> Result<Vec<discovery::DiscoveryRecord>, String>;
}

#[cfg(feature = "platform-ca-dns")]
#[async_trait::async_trait]
impl DiscoverySource for discovery::DiscoveryResolver {
    async fn records(
        &self,
        publication: &url::Url,
    ) -> Result<Vec<discovery::DiscoveryRecord>, String> {
        discovery::DiscoveryResolver::records(self, publication)
            .await
            .map_err(|e| e.to_string())
    }
}

/// The configured publication as the source an installation refreshes its
/// platform CA set from: the set is asked of exactly the configured
/// publication's installation, and with discovery configured the platform's
/// DNS records are read alongside. A set the records announce exactly is
/// taken on the DNS step; records that are not usable or do not match reject
/// that candidate, and the set is taken on the publication step. Either way
/// its holder applies it under the same rules, so neither step can bring back
/// an older set or a withdrawn generation.
pub struct PublishedPlatformCas {
    peers: Peers,
    discovery: Option<std::sync::Arc<dyn DiscoverySource>>,
}

impl PublishedPlatformCas {
    /// The source asking the publications alone, over `peers`.
    pub fn new(peers: &Peers) -> Self {
        Self {
            peers: peers.clone(),
            discovery: None,
        }
    }

    /// The source reading the platform's discovery records through
    /// `discovery` before it takes a fetched set.
    pub fn with_discovery(mut self, discovery: std::sync::Arc<dyn DiscoverySource>) -> Self {
        self.discovery = Some(discovery);
        self
    }

    /// The set `wire`, fetched from `endpoint`, with what the discovery
    /// records said of it.
    fn taken(
        wire: PlatformCas,
        records: Option<Result<Vec<discovery::DiscoveryRecord>, String>>,
        endpoint: &url::Url,
    ) -> Result<(PlatformCaSet, RefreshStep), String> {
        let step = match records {
            None => RefreshStep::Publication,
            Some(Ok(records)) => match discovery::check(&wire, &records, endpoint) {
                Ok(()) => RefreshStep::Discovery,
                Err(mismatch) => {
                    tracing::warn!(
                        %mismatch,
                        "platform CA discovery candidate rejected; the publication alone supplies the set"
                    );
                    RefreshStep::Publication
                }
            },
            Some(Err(reason)) => {
                tracing::warn!(
                    %reason,
                    "platform CA discovery not usable; the publication alone supplies the set"
                );
                RefreshStep::Publication
            }
        };
        Ok((set_of(wire).map_err(|e| e.to_string())?, step))
    }
}

/// Which step of the refresh order supplied a set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshStep {
    /// The platform's DNSSEC-secure discovery records announced exactly the
    /// fetched set.
    Discovery,
    /// The configured publication alone: no discovery is configured,
    /// its records were not usable, or they did not match the set.
    Publication,
}

#[async_trait::async_trait]
impl PlatformCaSource for PublishedPlatformCas {
    async fn fetch(&self, endpoint: &url::Url) -> Result<PlatformCaSet, String> {
        let publication =
            PlatformCaPublication::new(endpoint.clone(), &self.peers).map_err(|e| e.to_string())?;
        let (records, wire) = match &self.discovery {
            Some(discovery) => {
                let (records, wire) =
                    tokio::join!(discovery.records(endpoint), publication.fetch());
                (Some(records), wire)
            }
            None => (None, publication.fetch().await),
        };
        let (set, step) = Self::taken(wire.map_err(|e| e.to_string())?, records, endpoint)?;
        tracing::info!(revision = set.revision, ?step, "platform CA set fetched");
        Ok(set)
    }

    async fn crl(&self, endpoint: &url::Url, generation: u32) -> Result<Vec<u8>, String> {
        PlatformCaPublication::new(endpoint.clone(), &self.peers)
            .map_err(|e| e.to_string())?
            .fetch_crl(generation)
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests;
