// SPDX-License-Identifier: AGPL-3.0-only
//! Where an issuing organization's own publication is read: first at the
//! addresses the issuing installation's accepted participant certificate
//! registers for that organization, then at the installation this one is
//! connected to for that organization. The
//! entry connection an administrator registered for exactly that source
//! organization is the installation's association with it; its issuer's
//! origin serves the organization's CA generations in the platform
//! publication's format, and each generation's CRL apart from them. Where
//! they are read grants nothing: the recipient checks every certificate and
//! list as it checks any.

use std::sync::Arc;

use sid_fed::participant::Mount;
use sid_fed::recipient::{OrganizationPublications, PublishedIssuer};
use sid_infra::peer::Peers;
use sid_infra::platform_ca::{PlatformCaPublication, publication_at, set_of};
use sid_plugin::entry_connection::EntryConnectionStore;
use uuid::Uuid;

/// Organizations' publications at the installations of their registered
/// entry connections.
pub struct ConnectedPublications {
    connections: Arc<dyn EntryConnectionStore>,
    peers: Peers,
}

impl ConnectedPublications {
    /// The publications of `connections`' installations, called over `peers`.
    pub fn new(connections: Arc<dyn EntryConnectionStore>, peers: &Peers) -> Self {
        Self {
            connections,
            peers: peers.clone(),
        }
    }

    /// The publication at the installation whose issuer is `issuer`.
    fn publication(&self, issuer: &str) -> Result<PlatformCaPublication, String> {
        let issuer = url::Url::parse(issuer).map_err(|e| e.to_string())?;
        publication_at(&issuer)
            .and_then(|endpoint| PlatformCaPublication::new(endpoint, &self.peers))
            .map_err(|e| e.to_string())
    }

    /// The publications at the installations of the connections registered
    /// for exactly `organization`, the enabled ones first, each as it can be
    /// read or why not: one that names no publication is one failed
    /// candidate, never the end of the lookup. One that brings identities
    /// of several organizations (the platform's) is no association with any
    /// of them.
    async fn publications(
        &self,
        organization: Uuid,
    ) -> Result<Vec<Result<PlatformCaPublication, String>>, String> {
        let mut connections: Vec<_> = self
            .connections
            .list_entry_connections()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|c| {
                c.source
                    .is_some_and(|source| source.into_uuid() == organization)
            })
            .collect();
        connections.sort_by_key(|c| !c.enabled);
        Ok(connections
            .iter()
            .map(|connection| self.publication(&connection.issuer))
            .collect())
    }
}

#[async_trait::async_trait]
impl OrganizationPublications for ConnectedPublications {
    async fn issuer_status(
        &self,
        organization: Uuid,
        issuer: &[u8],
        discovered: &[Mount],
    ) -> Result<Option<PublishedIssuer>, String> {
        site_first(
            async {
                if discovered.is_empty() {
                    return Ok(None);
                }
                read_listing(
                    discovered
                        .iter()
                        .map(|mount| self.publication(mount.as_str()))
                        .collect(),
                    issuer,
                )
                .await
            },
            || async { read_listing(self.publications(organization).await?, issuer).await },
        )
        .await
    }

    async fn authorities(&self, issuer: &str) -> Result<Vec<Vec<u8>>, String> {
        let wire = self
            .publication(issuer)?
            .fetch()
            .await
            .map_err(|e| e.to_string())?;
        let set = set_of(wire).map_err(|e| e.to_string())?;
        Ok(set.generations.into_iter().map(|g| g.certificate).collect())
    }
}

/// The publication read `at_site` (the addresses an accepted participant
/// certificate of exactly the organization registers), and only when it
/// found none, the one `connected` reads through the registered
/// connections: a publication found at the site decides without the
/// connections ever being listed or read. A failure at either is kept,
/// the site's first, never turned into "not published".
async fn site_first<S, C, F>(at_site: S, connected: C) -> Result<Option<PublishedIssuer>, String>
where
    S: std::future::Future<Output = Result<Option<PublishedIssuer>, String>>,
    C: FnOnce() -> F,
    F: std::future::Future<Output = Result<Option<PublishedIssuer>, String>>,
{
    let site_failure = match at_site.await {
        Ok(Some(published)) => return Ok(Some(published)),
        Ok(None) => None,
        Err(reason) => Some(reason),
    };
    match connected().await {
        Ok(Some(published)) => Ok(Some(published)),
        Ok(None) => site_failure.map_or(Ok(None), Err),
        Err(reason) => Err(site_failure.unwrap_or(reason)),
    }
}

/// [`first_listing`] over `candidates` read over the network.
async fn read_listing(
    candidates: Vec<Result<PlatformCaPublication, String>>,
    issuer: &[u8],
) -> Result<Option<PublishedIssuer>, String> {
    first_listing(
        candidates,
        issuer,
        |publication: &PlatformCaPublication| {
            Box::pin(async move {
                let wire = publication.fetch().await.map_err(|e| e.to_string())?;
                set_of(wire).map_err(|e| e.to_string())
            })
        },
        |publication: &PlatformCaPublication, generation| {
            Box::pin(async move {
                publication
                    .fetch_crl(generation)
                    .await
                    .map_err(|e| e.to_string())
            })
        },
    )
    .await
}

/// One read of a candidate publication, borrowing it.
type Read<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, String>> + Send + 'a>>;

/// The first of `candidates`, read in turn by `fetch`, whose set lists
/// exactly the certificate `issuer`, with that generation's CRL read by
/// `crl` from the same candidate. A candidate that could not be built or
/// read, or whose list could not be read, is a failure; one that does not
/// list the certificate is passed over; neither ends the lookup. The last
/// failure when none lists it after one failed; none when every candidate
/// answered without it.
async fn first_listing<C>(
    candidates: Vec<Result<C, String>>,
    issuer: &[u8],
    fetch: impl for<'a> Fn(&'a C) -> Read<'a, sid_plugin::platform_ca::PlatformCaSet>,
    crl: impl for<'a> Fn(&'a C, u32) -> Read<'a, Vec<u8>>,
) -> Result<Option<PublishedIssuer>, String> {
    let mut failed = None;
    for candidate in candidates {
        let candidate = match candidate {
            Ok(candidate) => candidate,
            Err(reason) => {
                failed = Some(reason);
                continue;
            }
        };
        let set = match fetch(&candidate).await {
            Ok(set) => set,
            Err(reason) => {
                failed = Some(reason);
                continue;
            }
        };
        let Some(generation) = set
            .generations
            .iter()
            .find(|g| g.certificate == issuer)
            .map(|g| g.generation)
        else {
            continue;
        };
        match crl(&candidate, generation).await {
            Ok(crl) => {
                return Ok(Some(PublishedIssuer {
                    publication: set,
                    crl,
                }));
            }
            Err(reason) => failed = Some(reason),
        }
    }
    failed.map_or(Ok(None), Err)
}

#[cfg(test)]
mod tests;
