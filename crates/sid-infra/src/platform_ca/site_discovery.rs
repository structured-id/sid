// SPDX-License-Identifier: AGPL-3.0-only
//! Where the SID installation of a DNS domain is reached: the domain's SRV
//! record `_structuredid._tcp.<domain>` (RFC 2782).
//!
//! In plain words: somebody is invited as `alice#acme.example`. The domain's
//! owner publishes which host answers for it. The answer is one of three: a
//! list of hosts to try in order, a statement that the domain runs no such
//! service, or nothing published at all. A lookup that failed is none of
//! them: it is an error to retry, so a broken name server never sends an
//! invitation another way.
//!
//! A host found here is only where to ask. It is trusted under the domain's
//! own name, or under the host's name when DNSSEC proves the domain's owner
//! named that host (RFC 9525 §6.1).

use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::rdata::SRV;
use hickory_resolver::proto::rr::{Name, RData, RecordType};

use super::discovery::{DiscoveryError, DiscoveryResolver, NotProven};

/// The labels the record is published under, below the domain.
pub const SERVICE_LABELS: &str = "_structuredid._tcp";

/// The longest wait for the whole lookup with its validation chain.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);

/// A host that answers for a domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    /// The host's DNS name, lowercase, without the final dot.
    pub host: String,
    pub port: u16,
    /// DNSSEC proves the domain's owner named this host, so its TLS
    /// certificate may be for the host's name instead of the domain's.
    pub name_proven: bool,
}

/// What a domain publishes about its installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishedSite {
    /// The hosts to try, in order.
    At(Vec<Listener>),
    /// The domain states it runs no such service: nothing else is tried.
    Disabled,
    /// Conclusively nothing is published.
    NoRecord,
}

/// Why a domain's record was not read. None of these means that there is no
/// record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SiteLookupError {
    /// Not a DNS domain in its normalized spelling.
    #[error("not a DNS domain")]
    NoName,
    /// No conclusive answer; a later lookup may have one.
    #[error("the domain's site record did not resolve: {0}")]
    Unresolved(String),
    /// The record contradicts itself.
    #[error("the domain's site record is invalid: {0}")]
    Invalid(&'static str),
}

/// Reads site records through the system's name servers.
pub struct SiteResolver {
    validating: DiscoveryResolver,
    /// For a signed zone no chain of trust reaches: a validator withholds
    /// its records, and they count as any unsigned zone's.
    plain: TokioResolver,
}

impl SiteResolver {
    /// The resolver over the system configuration.
    pub fn new() -> Result<Self, SiteLookupError> {
        let builder = || {
            TokioResolver::builder_tokio().map_err(|e| SiteLookupError::Unresolved(e.to_string()))
        };
        Self::from_builders(builder()?, builder()?)
    }

    fn from_builders(
        validating: super::discovery::SystemBuilder,
        plain: super::discovery::SystemBuilder,
    ) -> Result<Self, SiteLookupError> {
        let unresolved = |e: &dyn std::fmt::Display| SiteLookupError::Unresolved(e.to_string());
        Ok(Self {
            validating: DiscoveryResolver::from_builder(validating).map_err(|e| unresolved(&e))?,
            plain: super::discovery::bounded(plain)
                .build()
                .map_err(|e| unresolved(&e))?,
        })
    }

    /// What `domain` publishes. Nothing but the domain is asked for.
    pub async fn site_of(&self, domain: &str) -> Result<PublishedSite, SiteLookupError> {
        let name = record_name(domain)?;
        let deadline = tokio::time::Instant::now() + LOOKUP_TIMEOUT;
        let timed_out = |_| SiteLookupError::Unresolved("timed out".into());
        let answer = tokio::time::timeout_at(
            deadline,
            self.validating
                .resolver()
                .lookup(name.clone(), RecordType::SRV),
        )
        .await
        .map_err(timed_out)?;
        match read(answer, Signatures::Checked) {
            Err(Unread::Bogus) => {}
            Err(Unread::Failed(error)) => return Err(error),
            Ok(site) => return Ok(site),
        }
        // Failing signatures end the lookup, unless the parent proves that
        // no chain of trust reaches the zone at all (RFC 4035 §5.2).
        let bogus = DiscoveryError::NotSecure(NotProven::Bogus);
        let outcome = self.validating.below_cut(&name, bogus, deadline).await;
        if !matches!(outcome, DiscoveryError::NotSecure(NotProven::Insecure)) {
            return Err(SiteLookupError::Unresolved(outcome.to_string()));
        }
        let answer = tokio::time::timeout_at(deadline, self.plain.lookup(name, RecordType::SRV))
            .await
            .map_err(timed_out)?;
        read(answer, Signatures::NoneReach).map_err(|unread| match unread {
            Unread::Failed(error) => error,
            Unread::Bogus => SiteLookupError::Unresolved("signatures do not validate".into()),
        })
    }
}

/// The name the record of `domain` is published at.
fn record_name(domain: &str) -> Result<Name, SiteLookupError> {
    // An address, or a spelling a URL host would be rewritten from, is no
    // normalized domain.
    match url::Host::parse(domain) {
        Ok(url::Host::Domain(written)) if written == domain && !domain.ends_with('.') => {}
        _ => return Err(SiteLookupError::NoName),
    }
    Name::from_ascii(format!("{SERVICE_LABELS}.{domain}.")).map_err(|_| SiteLookupError::NoName)
}

/// Why an answer states nothing about the domain.
enum Unread {
    /// The validator rejected the signatures.
    Bogus,
    Failed(SiteLookupError),
}

impl Unread {
    fn unresolved(why: impl std::fmt::Display) -> Self {
        Self::Failed(SiteLookupError::Unresolved(why.to_string()))
    }
}

/// What the resolver that gave an answer says about its signatures.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Signatures {
    /// Each record carries the validator's verdict.
    Checked,
    /// The zone is proven to be below no chain of trust, and the resolver
    /// checked nothing: a record's verdict means nothing.
    NoneReach,
}

fn read(answer: Result<Lookup, NetError>, signatures: Signatures) -> Result<PublishedSite, Unread> {
    let lookup = match answer {
        Ok(lookup) => lookup,
        Err(error) => return absence(error),
    };
    let mut records = Vec::new();
    // The name a CNAME leads to is as much the owner's word as the record
    // itself, so the whole chain must be proven.
    let mut proven = signatures == Signatures::Checked;
    for record in lookup.answers() {
        match &record.data {
            RData::SRV(srv) => records.push(srv.clone()),
            RData::CNAME(_) => {}
            _ => continue,
        }
        if signatures == Signatures::NoneReach {
            continue;
        }
        match record.proof {
            Proof::Secure => {}
            Proof::Insecure => proven = false,
            Proof::Bogus => return Err(Unread::Bogus),
            Proof::Indeterminate => {
                return Err(Unread::unresolved("its signatures could not be checked"));
            }
        }
    }
    published(records, proven, |sum| rand::random_range(0..=sum)).map_err(Unread::Failed)
}

/// Whether `error` states that there is no record: NXDOMAIN or NODATA
/// (RFC 2308 §2.1, §2.2), denied with a proof or from a zone that needs
/// none. Everything else leaves the question open.
fn absence(error: NetError) -> Result<PublishedSite, Unread> {
    let conclusive = match &error {
        NetError::Dns(DnsError::DnssecBogus) => return Err(Unread::Bogus),
        NetError::Dns(DnsError::Nsec {
            response, proof, ..
        }) => denied(response.metadata.response_code, *proof)?,
        NetError::Dns(DnsError::NoRecordsFound(none)) => match none.response_code {
            ResponseCode::NXDomain => true,
            // Name servers without an SOA are a referral, not NODATA.
            ResponseCode::NoError => none.soa.is_some() || none.ns.is_none(),
            _ => false,
        },
        _ => false,
    };
    if conclusive {
        Ok(PublishedSite::NoRecord)
    } else {
        Err(Unread::unresolved(error))
    }
}

/// Whether a denial with `code` that the validator judged `proof` settles
/// that there is no record: one proven, or one of a zone proven unsigned.
fn denied(code: ResponseCode, proof: Proof) -> Result<bool, Unread> {
    match proof {
        Proof::Bogus => Err(Unread::Bogus),
        Proof::Indeterminate => Ok(false),
        Proof::Secure | Proof::Insecure => Ok(matches!(
            code,
            ResponseCode::NXDomain | ResponseCode::NoError
        )),
    }
}

/// What `records`, the whole answer, state. `pick` draws a number from 0 to
/// its argument, both included.
fn published(
    records: Vec<SRV>,
    name_proven: bool,
    pick: impl FnMut(u32) -> u32,
) -> Result<PublishedSite, SiteLookupError> {
    if records.is_empty() {
        return Err(SiteLookupError::Unresolved("an answer without it".into()));
    }
    // A target of "." says the service is decidedly not available (RFC 2782).
    if records.iter().any(|srv| srv.target.is_root()) {
        return match records.len() {
            1 => Ok(PublishedSite::Disabled),
            _ => Err(SiteLookupError::Invalid("both disabled and served")),
        };
    }
    if records.iter().any(|srv| srv.port == 0) {
        return Err(SiteLookupError::Invalid("no port"));
    }
    Ok(PublishedSite::At(
        ordered(records, pick)
            .into_iter()
            .map(|srv| Listener {
                host: srv
                    .target
                    .to_ascii()
                    .trim_end_matches('.')
                    .to_ascii_lowercase(),
                port: srv.port,
                name_proven,
            })
            .collect(),
    ))
}

/// `records` in the order they are tried (RFC 2782): by priority, and within
/// one priority drawn by weight, those of weight 0 first in the running sum.
fn ordered(mut records: Vec<SRV>, mut pick: impl FnMut(u32) -> u32) -> Vec<SRV> {
    records.sort_by_key(|srv| (srv.priority, srv.weight != 0));
    let mut order = Vec::with_capacity(records.len());
    while let Some(first) = records.first() {
        let priority = first.priority;
        let group = records.partition_point(|srv| srv.priority == priority);
        // At most 65535 records of 16-bit weights: the sum fits.
        let sum = records[..group]
            .iter()
            .map(|srv| u32::from(srv.weight))
            .sum();
        let drawn = pick(sum);
        let mut running = 0;
        let chosen = records[..group]
            .iter()
            .position(|srv| {
                running += u32::from(srv.weight);
                running >= drawn
            })
            .expect("the draw is at most the sum");
        order.push(records.remove(chosen));
    }
    order
}

#[cfg(test)]
mod tests;
