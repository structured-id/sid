// SPDX-License-Identifier: AGPL-3.0-only
//! GeoIP resolution: where a client address is, for anomaly detection.
//!
//! An address is looked up in a local database file and never leaves the
//! installation.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use tracing::{debug, info, warn};

use sid_plugin::geoip::{Coordinates, GeoIpError, GeoIpProvider, GeoLocation};

/// Priority-based GeoIP resolution chain.
///
/// Queries providers in priority order (highest first). First success wins.
pub struct GeoIpChain {
    providers: Vec<Arc<dyn GeoIpProvider>>,
}

impl GeoIpChain {
    /// Create a new chain with the given providers, sorted here by priority.
    pub fn new(mut providers: Vec<Arc<dyn GeoIpProvider>>) -> Self {
        providers.sort_by_key(|p| std::cmp::Reverse(p.priority()));
        Self { providers }
    }

    /// Create a chain with no providers (returns None for all lookups).
    pub fn empty() -> Self {
        Self {
            providers: Vec::new(),
        }
    }

    /// Resolve an IP address to a geographic location.
    pub async fn resolve(&self, ip: IpAddr) -> Option<GeoLocation> {
        for provider in &self.providers {
            match provider.resolve(ip).await {
                Ok(location) => {
                    debug!(
                        ip = %ip,
                        provider = provider.provider_name(),
                        country = %location.country,
                        "GeoIP resolved"
                    );
                    return Some(location);
                }
                Err(GeoIpError::NotFound) => {
                    debug!(
                        ip = %ip,
                        provider = provider.provider_name(),
                        "IP not found in provider, trying next"
                    );
                }
                Err(e) => {
                    warn!(
                        ip = %ip,
                        provider = provider.provider_name(),
                        error = %e,
                        "GeoIP provider error, trying next"
                    );
                }
            }
        }

        None
    }

    /// Number of registered providers.
    pub fn provider_count(&self) -> usize {
        self.providers.len()
    }
}

/// A location database in the MaxMind DB file format, held in memory: DB-IP
/// and MaxMind both publish country and city databases in it.
pub struct MmdbProvider {
    reader: maxminddb::Reader<Vec<u8>>,
    name: String,
}

impl MmdbProvider {
    /// Read the database file at `path`.
    pub fn open(path: &Path) -> Result<Self, GeoIpError> {
        let reader = maxminddb::Reader::open_readfile(path)
            .map_err(|e| GeoIpError::Database(format!("{}: {e}", path.display())))?;
        info!(
            path = %path.display(),
            database = %reader.metadata().database_type,
            "GeoIP database loaded"
        );
        Ok(Self {
            reader,
            name: format!("mmdb:{}", path.display()),
        })
    }
}

/// The fields read of a record; a country database states only the first.
#[derive(Debug, serde::Deserialize)]
struct MmdbRecord {
    country: Option<MmdbCountry>,
    city: Option<MmdbCity>,
    location: Option<MmdbLocation>,
}

#[derive(Debug, serde::Deserialize)]
struct MmdbCountry {
    iso_code: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct MmdbCity {
    names: Option<std::collections::HashMap<String, String>>,
}

#[derive(Debug, serde::Deserialize)]
struct MmdbLocation {
    latitude: Option<f64>,
    longitude: Option<f64>,
}

#[async_trait]
impl GeoIpProvider for MmdbProvider {
    async fn resolve(&self, ip: IpAddr) -> Result<GeoLocation, GeoIpError> {
        // A lookup that finds no network for the address is not an error in the
        // reader: it yields a result holding no data, and decoding it gives None.
        let record: MmdbRecord = self
            .reader
            .lookup(ip)
            .map_err(|e| GeoIpError::LookupFailed(e.to_string()))?
            .decode()
            .map_err(|e| GeoIpError::LookupFailed(e.to_string()))?
            .ok_or(GeoIpError::NotFound)?;

        let country = record
            .country
            .and_then(|c| c.iso_code)
            .ok_or(GeoIpError::NotFound)?;

        let city = record
            .city
            .and_then(|c| c.names)
            .and_then(|n| n.get("en").cloned());

        let coordinates = record.location.and_then(|l| {
            Some(Coordinates {
                latitude: l.latitude?,
                longitude: l.longitude?,
            })
        });

        Ok(GeoLocation {
            country,
            city,
            coordinates,
        })
    }

    fn provider_name(&self) -> &str {
        &self.name
    }
}

/// The chain over the `database` file a deployment names
/// (`SID_GEOIP_MMDB_PATH`), or one that locates nothing when it names none.
/// A named file that cannot be read, an empty name included, is an error:
/// without it the country rules would silently pass every sign-in.
pub fn chain_over_database(database: Option<&Path>) -> Result<GeoIpChain, GeoIpError> {
    match database {
        Some(path) => Ok(GeoIpChain::new(vec![Arc::new(MmdbProvider::open(path)?)])),
        None => {
            info!("No GeoIP database configured: country and location rules have no data");
            Ok(GeoIpChain::empty())
        }
    }
}

#[cfg(test)]
mod tests;
