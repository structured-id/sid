// SPDX-License-Identifier: AGPL-3.0-only
//! Outbound HTTP client construction.

/// Failure to construct an outbound client using the host's TLS selection.
#[derive(Debug, thiserror::Error)]
pub enum HttpClientError {
    /// The host must select its process provider before constructing clients.
    #[error("the host has not selected a TLS crypto provider")]
    ProviderNotSelected,
    /// Client configuration, trust roots or resolver initialization failed.
    #[error("HTTP client configuration: {0}")]
    Configuration(#[from] reqwest::Error),
}

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

/// Construct a builder using the provider explicitly installed by the host.
/// Refuse an absent selection before reqwest can choose its own backend.
pub fn client_builder() -> Result<reqwest::ClientBuilder, HttpClientError> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        return Err(HttpClientError::ProviderNotSelected);
    }
    Ok(reqwest::Client::builder())
}

/// A builder for requests to an address an untrusted party chose (a
/// browser's push endpoint): its host names resolve only to public
/// addresses, so the address cannot reach the installation's own network.
/// A URL naming an IP literal skips name resolution; check it with
/// [`public_destination`] before sending.
pub fn public_client_builder() -> Result<reqwest::ClientBuilder, HttpClientError> {
    Ok(client_builder()?.dns_resolver(Arc::new(PublicResolver)))
}

/// Whether `url` names a public host: an IP literal must be a public
/// address; a name is left to the resolver of [`public_client_builder`].
pub fn public_destination(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => is_public_address(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => is_public_address(IpAddr::V6(ip)),
        Some(url::Host::Domain(_)) => true,
        None => false,
    }
}

/// Whether `ip` can be a host on the public internet: not unspecified,
/// loopback, private, link-local, shared (CGNAT), broadcast, multicast,
/// documentation, benchmarking or reserved space.
pub fn is_public_address(ip: IpAddr) -> bool {
    fn is_public_v4(v4: Ipv4Addr) -> bool {
        let [a, b, ..] = v4.octets();
        !(v4.is_unspecified()
            || v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_broadcast()
            || v4.is_documentation()
            || v4.is_multicast()
            // Shared address space of carrier-grade NAT (100.64.0.0/10, RFC 6598).
            || (a == 100 && (b & 0xC0) == 64)
            // Benchmarking (198.18.0.0/15, RFC 2544) and reserved (240.0.0.0/4).
            || (a == 198 && (b & 0xFE) == 18)
            || a >= 240)
    }
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => {
                !(v6.is_unspecified()
                    || v6.is_loopback()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.is_multicast())
            }
        },
    }
}

/// The system resolver, answering only a name's public addresses.
struct PublicResolver;

/// A name that resolves to no public address: the cause of a refused
/// connection of a [`public_client_builder`] client.
#[derive(Debug, thiserror::Error)]
#[error("the host resolves to no public address")]
pub struct NoPublicAddress;

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let public: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|address| is_public_address(address.ip()))
                .collect();
            if public.is_empty() {
                return Err(Box::new(NoPublicAddress) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(public.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests;
