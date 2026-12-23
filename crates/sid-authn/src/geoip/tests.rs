// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use std::net::Ipv4Addr;

const ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

/// Stub provider that returns a fixed location for any IP.
struct StubProvider {
    country: &'static str,
    priority: i32,
}

#[async_trait]
impl GeoIpProvider for StubProvider {
    async fn resolve(&self, _ip: IpAddr) -> Result<GeoLocation, GeoIpError> {
        Ok(GeoLocation {
            country: self.country.to_string(),
            city: None,
            coordinates: None,
        })
    }
    fn provider_name(&self) -> &str {
        "stub"
    }
    fn priority(&self) -> i32 {
        self.priority
    }
}

/// Provider that always returns NotFound.
struct NotFoundProvider;

#[async_trait]
impl GeoIpProvider for NotFoundProvider {
    async fn resolve(&self, _ip: IpAddr) -> Result<GeoLocation, GeoIpError> {
        Err(GeoIpError::NotFound)
    }
    fn provider_name(&self) -> &str {
        "not_found"
    }
}

/// Provider that always errors.
struct ErrorProvider;

#[async_trait]
impl GeoIpProvider for ErrorProvider {
    async fn resolve(&self, _ip: IpAddr) -> Result<GeoLocation, GeoIpError> {
        Err(GeoIpError::Unavailable("down".to_string()))
    }
    fn provider_name(&self) -> &str {
        "error"
    }
}

// ── GeoIpChain ──

#[tokio::test]
async fn test_chain_empty_returns_none() {
    assert!(GeoIpChain::empty().resolve(ADDRESS).await.is_none());
}

#[tokio::test]
async fn test_chain_priority_ordering() {
    let chain = GeoIpChain::new(vec![
        Arc::new(StubProvider {
            country: "DE",
            priority: 1,
        }),
        Arc::new(StubProvider {
            country: "US",
            priority: 100,
        }),
    ]);
    assert_eq!(chain.provider_count(), 2);
    assert_eq!(chain.resolve(ADDRESS).await.unwrap().country, "US");
}

/// A provider that does not know the address, or fails, passes the question
/// to the next one.
#[tokio::test]
async fn test_chain_falls_back_to_the_next_provider() {
    let fallback = || {
        Arc::new(StubProvider {
            country: "US",
            priority: -1,
        }) as Arc<dyn GeoIpProvider>
    };
    let unknown = GeoIpChain::new(vec![Arc::new(NotFoundProvider), fallback()]);
    assert_eq!(unknown.resolve(ADDRESS).await.unwrap().country, "US");
    let failing = GeoIpChain::new(vec![Arc::new(ErrorProvider), fallback()]);
    assert_eq!(failing.resolve(ADDRESS).await.unwrap().country, "US");
}

#[tokio::test]
async fn test_chain_all_fail_returns_none() {
    let chain = GeoIpChain::new(vec![Arc::new(NotFoundProvider), Arc::new(ErrorProvider)]);
    assert!(chain.resolve(ADDRESS).await.is_none());
}

// ── MmdbProvider ──

/// A MaxMind DB file (format 2.0) of one record: IPv4 addresses below
/// 128.0.0.0 are in it, every other address is not.
fn database(record: &[u8]) -> Vec<u8> {
    fn text(s: &str) -> Vec<u8> {
        assert!(s.len() < 29, "longer strings are encoded differently");
        [&[0x40 | s.len() as u8], s.as_bytes()].concat()
    }
    // One tree node of two 24-bit values: bit 0 leads to the record, which is
    // the node count, the 16 separator bytes and its offset in the data; bit
    // 1 to the node count itself, which says "not found".
    let mut file = vec![0, 0, 1 + 16, 0, 0, 1];
    file.extend([0; 16]);
    file.extend(record);
    file.extend(b"\xab\xcd\xefMaxMind.com");
    let uint16 = |v: u8| vec![0xA1, v];
    let metadata = [
        ("binary_format_major_version", uint16(2)),
        ("binary_format_minor_version", uint16(0)),
        ("build_epoch", vec![0x01, 2, 1]),
        ("database_type", text("Test")),
        ("description", vec![0xE0]),
        ("ip_version", uint16(4)),
        ("languages", vec![0x00, 4]),
        ("node_count", vec![0xC1, 1]),
        ("record_size", uint16(24)),
    ];
    file.push(0xE0 | metadata.len() as u8);
    for (key, value) in metadata {
        file.extend(text(key));
        file.extend(value);
    }
    file
}

/// `{"country": {"iso_code": "DE"}}`, as a country database states a place.
const COUNTRY_RECORD: &[u8] = b"\xE1\x47country\xE1\x48iso_code\x42DE";

/// The provider over a database of `record`.
fn provider(record: &[u8]) -> MmdbProvider {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), database(record)).unwrap();
    MmdbProvider::open(file.path()).unwrap()
}

/// Regression: a record without coordinates was read as latitude 0,
/// longitude 0, a real place in the Gulf of Guinea that impossible travel
/// then measured distances from.
#[tokio::test]
async fn a_country_record_states_no_coordinates() {
    let found = provider(COUNTRY_RECORD).resolve(ADDRESS).await.unwrap();
    assert_eq!(
        found,
        GeoLocation {
            country: "DE".to_string(),
            city: None,
            coordinates: None,
        }
    );
}

/// A city record gives its English name and coordinates; one naming only a
/// latitude names no point.
#[tokio::test]
async fn a_city_record_states_its_coordinates() {
    let latitude = [&b"\x48latitude\x68"[..], &52.5_f64.to_be_bytes()].concat();
    let longitude = [&b"\x49longitude\x68"[..], &13.25_f64.to_be_bytes()].concat();
    let record = |location: &[u8]| {
        [
            &b"\xE3\x47country\xE1\x48iso_code\x42DE"[..],
            b"\x44city\xE1\x45names\xE1\x42en\x46Berlin",
            b"\x48location",
            location,
        ]
        .concat()
    };

    let whole = record(&[&[0xE2], &latitude[..], &longitude[..]].concat());
    let found = provider(&whole).resolve(ADDRESS).await.unwrap();
    assert_eq!(found.country, "DE");
    assert_eq!(found.city.as_deref(), Some("Berlin"));
    assert_eq!(
        found.coordinates,
        Some(Coordinates {
            latitude: 52.5,
            longitude: 13.25,
        })
    );

    let half = record(&[&[0xE1], &latitude[..]].concat());
    let found = provider(&half).resolve(ADDRESS).await.unwrap();
    assert_eq!(found.coordinates, None);
}

/// An address no network of the database holds, and a record naming no
/// country, are both "not found".
#[tokio::test]
async fn an_unknown_address_or_country_is_not_found() {
    let absent = provider(COUNTRY_RECORD)
        .resolve("203.0.113.7".parse().unwrap())
        .await;
    assert!(matches!(absent, Err(GeoIpError::NotFound)), "{absent:?}");
    let unnamed = provider(b"\xE0").resolve(ADDRESS).await;
    assert!(matches!(unnamed, Err(GeoIpError::NotFound)), "{unnamed:?}");
}

/// A database that is named but cannot be read stops the start: a warning
/// alone left the country rules without data, passing every sign-in.
#[tokio::test]
async fn a_named_database_that_cannot_be_read_is_an_error() {
    let missing = chain_over_database(Some(Path::new("/nonexistent/file.mmdb")));
    assert!(matches!(missing, Err(GeoIpError::Database(_))));

    let garbage = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(garbage.path(), b"not a database").unwrap();
    let unreadable = chain_over_database(Some(garbage.path()));
    assert!(matches!(unreadable, Err(GeoIpError::Database(_))));
}

/// An empty name is a setting that names no file, not an absent one: it is
/// refused, or a deployment whose value came out empty would run without data
/// for its country rules.
#[tokio::test]
async fn an_empty_database_name_is_an_error() {
    let empty = chain_over_database(Some(Path::new("")));
    assert!(matches!(empty, Err(GeoIpError::Database(_))));
}

/// The named database answers; with none named nothing is located and nothing
/// outside is asked.
#[tokio::test]
async fn the_chain_reads_only_the_named_database() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), database(COUNTRY_RECORD)).unwrap();
    let named = chain_over_database(Some(file.path())).unwrap();
    assert_eq!(named.provider_count(), 1);
    assert_eq!(named.resolve(ADDRESS).await.unwrap().country, "DE");

    assert_eq!(chain_over_database(None).unwrap().provider_count(), 0);
}

/// A published database, as the images carry it.
#[tokio::test]
#[ignore = "reads the database SID_GEOIP_MMDB_PATH names"]
async fn a_published_database_locates_known_addresses() {
    let path = std::env::var_os("SID_GEOIP_MMDB_PATH").expect("SID_GEOIP_MMDB_PATH");
    let provider = MmdbProvider::open(Path::new(&path)).unwrap();
    assert_eq!(provider.resolve(ADDRESS).await.unwrap().country, "US");
    let v6 = provider.resolve("2a00:1450:4001::1".parse().unwrap()).await;
    assert!(v6.is_ok(), "IPv6 is covered: {v6:?}");
    for private in ["192.168.1.1", "127.0.0.1"] {
        let found = provider.resolve(private.parse().unwrap()).await;
        assert!(
            matches!(found, Err(GeoIpError::NotFound)),
            "{private}: {found:?}"
        );
    }
}
