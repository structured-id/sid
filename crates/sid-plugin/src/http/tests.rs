// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

/// Constructing an outbound client must leave backend selection to its host.
#[test]
fn client_construction_does_not_install_a_provider() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    assert!(matches!(
        client_builder(),
        Err(HttpClientError::ProviderNotSelected)
    ));
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_none(),
        "the HTTP library selected a TLS backend for its embedding host"
    );
}

/// Missing host configuration is a typed refusal, with no implicit installation.
#[test]
fn test_client_builds_without_a_preinstalled_provider() {
    assert!(matches!(
        client_builder(),
        Err(HttpClientError::ProviderNotSelected)
    ));
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
}

/// Callers construct clients independently and in any order, so the second
/// call must behave exactly like the first.
#[test]
fn test_repeated_calls_keep_working() {
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .unwrap();
    assert!(client_builder().unwrap().build().is_ok());
    assert!(client_builder().unwrap().build().is_ok());
}

/// A caller's explicit selection retains its identity across client creation.
#[test]
fn test_preserves_the_host_provider() {
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .unwrap();
    let selected = rustls::crypto::CryptoProvider::get_default().unwrap();
    assert!(client_builder().unwrap().build().is_ok());
    assert!(std::sync::Arc::ptr_eq(
        selected,
        rustls::crypto::CryptoProvider::get_default().unwrap()
    ));
}

/// Exercise an actual HTTPS request, preserving verification and host selection.
async fn https_with(provider: rustls::crypto::CryptoProvider) {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    provider.install_default().unwrap();
    let selected = rustls::crypto::CryptoProvider::get_default().unwrap();
    let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let client = client_builder()
        .unwrap()
        .add_root_certificate(reqwest::Certificate::from_der(identity.cert.der()).unwrap())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    assert!(Arc::ptr_eq(
        selected,
        rustls::crypto::CryptoProvider::get_default().unwrap()
    ));
    let config =
        rustls::ServerConfig::builder_with_provider(Arc::new(sid_crypto::tls::aws_lc::provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(tokio::time::timeout(Duration::from_secs(20), async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(stream)
            .await
            .unwrap();
        let mut request = [0; 1024];
        let mut used = 0;
        loop {
            assert!(used < request.len(), "bounded test request headers");
            let read = stream.read(&mut request[used..]).await.unwrap();
            assert_ne!(read, 0, "complete HTTP request headers");
            used += read;
            if request[..used].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                break;
            }
        }
        assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    }));
    let response = client.get(format!("https://{address}/")).send().await;
    peer.await
        .unwrap()
        .expect("local TLS peer completed before its timeout");
    let response = response.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "ok");
}

/// The stock SID backend carries a real verified HTTPS request.
#[tokio::test]
async fn https_uses_the_host_aws_lc_provider() {
    https_with(sid_crypto::tls::aws_lc::provider()).await;
}

/// An embedding host can explicitly select RustCrypto for the same HTTP path.
#[tokio::test]
async fn https_uses_the_host_rustcrypto_provider() {
    https_with(sid_crypto::tls::rustcrypto::provider()).await;
}

/// Only addresses that can be internet hosts count as public: the
/// installation's own, private, shared, link-local, multicast and reserved
/// space does not, in IPv4, IPv6 and IPv4-mapped IPv6 form.
/// Bug prevented: an untrusted address reaching a service inside the
/// installation's network.
#[test]
fn only_internet_hosts_are_public_addresses() {
    for internal in [
        "0.0.0.0",
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
    ] {
        assert!(
            !is_public_address(internal.parse().unwrap()),
            "{internal} is not public"
        );
    }
    for public in [
        "8.8.8.8",
        "142.250.74.46",
        "2606:4700::1111",
        "::ffff:8.8.8.8",
    ] {
        assert!(is_public_address(public.parse().unwrap()), "{public}");
    }
}

/// An IP literal in a URL must itself be public; a name is left to the
/// resolver.
/// Bug prevented: `https://169.254.169.254/` reaching a metadata service
/// past a resolver that never sees it.
#[test]
fn a_literal_destination_must_be_public() {
    let url = |s: &str| url::Url::parse(s).unwrap();
    assert!(!public_destination(&url("https://169.254.169.254/latest")));
    assert!(!public_destination(&url("https://[::1]:8443/push")));
    assert!(public_destination(&url("https://8.8.8.8/push")));
    assert!(public_destination(&url(
        "https://fcm.googleapis.com/fcm/send/x"
    )));
}

/// A name resolving only to an internal address is refused before any
/// connection: the local server never sees a request.
/// Bug prevented: a push endpoint naming an internal host by a DNS name.
#[tokio::test]
async fn a_name_resolving_inside_is_never_connected() {
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = public_client_builder().unwrap().build().unwrap();
    let error = client
        .get(format!("http://localhost:{port}/"))
        .send()
        .await
        .unwrap_err();
    assert!(error.is_connect(), "{error:?}");
    let accepted =
        tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await;
    assert!(accepted.is_err(), "the internal host was connected to");
}
