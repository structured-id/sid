// SPDX-License-Identifier: AGPL-3.0-only
//! The site that serves a domain, found through the domain's DNS and asked of
//! the host it names over native gRPC
//! (`sid.v1.federation.SiteLookupService`).
//!
//! In plain words: to reach `alice#acme.example`, the domain's record is read
//! first. The host it names must hold a TLS certificate for `acme.example`
//! (RFC 9525 §6.1); one for its own name is enough only where DNSSEC proves
//! that the domain's owner named it. That host then says which exact address
//! serves the domain, and the caller verifies the certificate of that site.

use sid_plugin::federated_sites::{
    AnsweredSite, DomainSite, FederatedSites, SiteLookupError, Unpublished,
};
use sid_plugin::invitation_notice::NoticeError;
use sid_proto::sid::v1::federation::ResolveServedDomainRequest;
use sid_proto::sid::v1::federation::site_lookup_service_client::SiteLookupServiceClient;

use super::invitation_notice::hand_over;
use super::site_discovery::{Listener, PublishedSite, SiteLookupError as Unread, SiteResolver};
use crate::peer::{CALL_TIMEOUT, CallFailure, MAX_ANSWER, Peers, failure};

/// The port of a domain that publishes no record.
const DOMAIN_PORT: u16 = 443;

/// The federation's sites as their domains' DNS names them.
pub struct DiscoveredSites {
    peers: Peers,
    resolver: SiteResolver,
}

impl DiscoveredSites {
    /// The sites called over `peers`, found with `resolver`.
    pub fn new(peers: &Peers, resolver: SiteResolver) -> Self {
        Self {
            peers: peers.clone(),
            resolver,
        }
    }
}

#[async_trait::async_trait]
impl FederatedSites for DiscoveredSites {
    async fn find(
        &self,
        domain: &str,
        unpublished: Unpublished,
    ) -> Result<DomainSite, SiteLookupError> {
        let published = self.resolver.site_of(domain).await.map_err(|e| match e {
            Unread::Unresolved(_) => SiteLookupError::Unavailable(e.to_string()),
            Unread::NoName | Unread::Invalid(_) => SiteLookupError::Refused(e.to_string()),
        })?;
        let listeners = match (published, unpublished) {
            (PublishedSite::At(listeners), _) => listeners,
            (PublishedSite::Disabled, _) => return Ok(DomainSite::Disabled),
            (PublishedSite::NoRecord, Unpublished::Report) => return Ok(DomainSite::Unpublished),
            (PublishedSite::NoRecord, Unpublished::AskDomain) => vec![Listener {
                host: domain.to_owned(),
                port: DOMAIN_PORT,
                name_proven: false,
            }],
        };
        ask(&self.peers, domain, &listeners).await
    }

    async fn notify(&self, mount: &str, notice: &[u8]) -> Result<Vec<u8>, NoticeError> {
        hand_over(&self.peers, mount, notice).await
    }
}

/// Ask the first of `listeners` that answers which site serves `domain`. The
/// domain's owner sets how many there are, so all of them share the time of
/// one call.
async fn ask(
    peers: &Peers,
    domain: &str,
    listeners: &[Listener],
) -> Result<DomainSite, SiteLookupError> {
    let asked = async {
        let mut last = String::from("no host to ask");
        for listener in listeners {
            let own = (listener.name_proven && listener.host != domain).then_some(&*listener.host);
            for name in [Some(domain), own].into_iter().flatten() {
                match ask_one(peers, domain, listener, name).await {
                    Ok(site) => return Ok(DomainSite::Answered(site)),
                    // The host authenticated for the domain decided: another
                    // one is not asked to decide otherwise.
                    Err(CallFailure::Refused { reason }) => {
                        return Err(SiteLookupError::Refused(reason));
                    }
                    Err(away) => last = format!("{}: {away}", listener.host),
                }
            }
        }
        Err(SiteLookupError::Unavailable(last))
    };
    tokio::time::timeout(CALL_TIMEOUT, asked)
        .await
        .unwrap_or_else(|_| Err(SiteLookupError::Unavailable("timed out".into())))
}

/// Ask `listener`, once it proves to be `name`, which site serves `domain`.
async fn ask_one(
    peers: &Peers,
    domain: &str,
    listener: &Listener,
    name: &str,
) -> Result<AnsweredSite, CallFailure> {
    let peer = peers
        .answering_for(name, &listener.host, listener.port)
        .map_err(|e| CallFailure::NotSent(e.to_string()))?;
    SiteLookupServiceClient::with_origin(peer.channel(), peer.origin())
        .max_decoding_message_size(MAX_ANSWER)
        .resolve_served_domain(ResolveServedDomainRequest {
            domain: domain.to_owned(),
        })
        .await
        .map(|answered| {
            let site = answered.into_inner();
            AnsweredSite {
                mount: site.mount,
                certificate: site.certificate,
                chain: site.chain,
            }
        })
        .map_err(|status| failure(&status))
}

#[cfg(test)]
mod tests;
