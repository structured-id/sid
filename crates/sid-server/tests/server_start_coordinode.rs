// SPDX-License-Identifier: AGPL-3.0-only
//! The server started from its settings with its records on a separately
//! running CoordiNode server, as its binary starts it. The test sets process
//! settings, so it is the only test of its binary.
#![cfg(all(feature = "http", feature = "storage-coordinode"))]

const ISSUER: &str = "https://sid.example.com";

/// The test server's gRPC endpoint (docker-compose.test.yml).
fn endpoint() -> String {
    std::env::var("SID_TEST_COORDINODE_URL").unwrap_or_else(|_| "http://localhost:7099".into())
}

/// Run the catalog statement `statement` from the operator's session, one at
/// a time across the run's test processes, as an operator prepares the
/// installation's namespace before the server starts.
async fn catalog(statement: String) {
    let _turn = tokio::task::spawn_blocking(|| {
        let path = std::env::temp_dir().join("sid-coordinode-operator.lock");
        let file = std::fs::File::create(path).expect("the operator's lock file");
        file.lock().expect("the operator's turn");
        file
    })
    .await
    .unwrap();
    let mut client = coordinode_client::CoordinodeClient::builder(endpoint())
        .namespace("default")
        .build()
        .await
        .expect("the test CoordiNode server");
    client
        .execute_cypher(statement.as_str())
        .await
        .unwrap_or_else(|e| panic!("{statement}: {e}"));
}

/// An address nothing listens on: bound once, then released.
fn free_address() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// The body of `GET url` once the listener answers, which must be 200.
async fn get(client: &reqwest::Client, url: &str) -> serde_json::Value {
    let mut tries = 0;
    let answer = loop {
        match client.get(url).send().await {
            Ok(answer) => break answer,
            Err(e) if e.is_connect() && tries < 100 => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(e) => panic!("GET {url}: {e}"),
        }
    };
    assert_eq!(answer.status(), reqwest::StatusCode::OK, "GET {url}");
    answer.json().await.unwrap()
}

/// A Community Edition server whose settings name a CoordiNode server and a
/// namespace its operator provisioned opens its installation there and
/// serves it: the issuer it provisioned at start is read back through the
/// HTTP discovery and key set, from that store.
/// Bug prevented: the network placement passing its storage scenarios while
/// the server itself could not start or serve over it.
#[test]
fn the_server_serves_from_a_coordinode_server() {
    let data = tempfile::tempdir().unwrap();
    let http = free_address();
    let namespace = format!("sid_{}", uuid::Uuid::now_v7().simple());
    let settings = [
        ("SID_STORAGE_BACKEND", "coordinode".to_owned()),
        ("SID_STORAGE_COORDINODE_ENDPOINT", endpoint()),
        ("SID_STORAGE_COORDINODE_NAMESPACE", namespace.clone()),
        ("SID_DATA_DIR", data.path().to_str().unwrap().to_owned()),
        ("SID_ISSUER", ISSUER.to_owned()),
        ("SID_RP_ID", "sid.example.com".to_owned()),
        ("SID_RP_ORIGIN", ISSUER.to_owned()),
        ("SID_BIND", http.to_string()),
        ("SID_NATS_URL", "in-process".to_owned()),
        // The Cluster KEK the installation DEK is wrapped under.
        ("SID_KEK_SOURCE", "env".to_owned()),
        ("SID_CLUSTER_KEK", "07".repeat(32)),
        ("SID_CLUSTER_KEK_VERSION", "1".to_owned()),
    ];
    for (name, value) in settings {
        // SAFETY: the test's only thread so far; the runtime starts below.
        unsafe { std::env::set_var(name, value) };
    }
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .expect("no TLS provider is installed yet");
    sid_crypto::jwt::install_jwt_provider().unwrap();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // The operator provisions the installation's namespace; SID never
        // creates one.
        catalog(format!("CREATE NAMESPACE {namespace}")).await;
        let grpc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = sid_server::init::init_ce_with(Default::default())
            .await
            .unwrap();
        let services = sid_server::serve::CeServices::new(&c, Default::default())
            .await
            .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn(sid_server::serve::serve_on(grpc, c, services, async {
            stopped.await.ok();
        }));

        let client = reqwest::Client::new();
        let discovery = get(
            &client,
            &format!("http://{http}/.well-known/openid-configuration"),
        )
        .await;
        assert_eq!(discovery["issuer"], ISSUER);
        let keys = get(&client, &format!("http://{http}/jwks")).await;
        assert!(!keys["keys"].as_array().unwrap().is_empty());

        stop.send(()).unwrap();
        // The namespace is left with the run's fresh test server.
        serving.await.unwrap().unwrap();
    });
    runtime.shutdown_background();
}
