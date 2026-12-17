// SPDX-License-Identifier: AGPL-3.0-only
//! The `sid-server` binary serves every CE service, each one answering SERVING
//! on the gRPC health service of a running server (which registers a service
//! and its health status together), and on SIGTERM reports NOT_SERVING and
//! stops within its drain interval.

use std::net::TcpListener;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sid_proto::sid::v1 as pb;
use tonic::transport::Channel;
use tonic_health::pb::HealthCheckRequest;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;

/// Every CE service a CE server must serve.
const CE_SERVICES: &[&str] = &[
    pb::identity_service_server::SERVICE_NAME,
    pb::auth_service_server::SERVICE_NAME,
    pb::project_service_server::SERVICE_NAME,
    pb::authz_service_server::SERVICE_NAME,
    pb::admin_service_server::SERVICE_NAME,
    pb::branding_service_server::SERVICE_NAME,
    pb::flow_config_service_server::SERVICE_NAME,
    pb::flow_action_service_server::SERVICE_NAME,
    pb::delivery_management_service_server::SERVICE_NAME,
    pb::admin::enrollment_service_server::SERVICE_NAME,
    // The service accounts an installation's own services sign in as.
    pb::machine_user_service_server::SERVICE_NAME,
    pb::admin::security_service_server::SERVICE_NAME,
    pb::admin::realm_service_server::SERVICE_NAME,
    pb::authz::governance_service_server::SERVICE_NAME,
    pb::events::event_stream_service_server::SERVICE_NAME,
    pb::account::account_service_server::SERVICE_NAME,
    pb::scim_service_server::SERVICE_NAME,
    pb::scim_protocol_service_server::SERVICE_NAME,
];

/// Startup includes migrating a fresh schema.
const STARTUP_LIMIT: Duration = Duration::from_secs(120);

/// A server process, stopped when the test ends.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        if let Err(e) = self.0.kill() {
            eprintln!("stopping the server: {e}");
        }
        if let Err(e) = self.0.wait() {
            eprintln!("waiting for the server: {e}");
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind an ephemeral port")
        .local_addr()
        .expect("local address")
        .port()
}

/// Starts `binary` against the test stack (PostgreSQL 54399 in its own schema,
/// Redis 63799, NATS 4399), ignoring any SID setting of the caller.
fn start(binary: &str, data_dir: &std::path::Path, port: u16, env: &[(&str, &str)]) -> Server {
    let schema = format!("served_{}", uuid::Uuid::now_v7().simple());
    let storage = [
        (
            "SID_DATABASE_URL",
            "postgres://sid:sid_dev@localhost:54399/sid",
        ),
        ("SID_STORAGE_POSTGRESQL_SCHEMA", schema.as_str()),
    ];
    start_on(binary, data_dir, port, &storage, env)
}

/// Starts `binary` on the store `storage` names, with the rest of the test
/// stack (Redis 63799, NATS 4399), ignoring any SID setting of the caller.
fn start_on(
    binary: &str,
    data_dir: &std::path::Path,
    port: u16,
    storage: &[(&str, &str)],
    env: &[(&str, &str)],
) -> Server {
    let mut cmd = Command::new(binary);
    for (key, _) in std::env::vars() {
        if key.starts_with("SID_") {
            cmd.env_remove(key);
        }
    }
    // The server is built with its web UI and does not start without both
    // applications' entry pages: this machine has no delivery's bundles, so
    // the server is given a directory holding the two pages.
    let ui = data_dir.join("ui");
    for application in ["account", "admin"] {
        let bundle = ui.join(application);
        std::fs::create_dir_all(&bundle).expect("a bundle directory");
        std::fs::write(bundle.join("index.html"), "<!doctype html><html></html>")
            .expect("an entry page");
    }
    cmd.env("SID_UI_DIR", &ui);
    cmd.envs(storage.iter().copied())
        .env("SID_DATA_DIR", data_dir)
        .env("SID_NATS_URL", "nats://localhost:4399")
        // No notification service runs beside this server.
        .env("SID_EVENT_RECEIVERS", "none")
        .env("SID_REDIS_URL", "redis://localhost:63799")
        .env("SID_IPINTEL_PROVIDERS", "none")
        .env("SID_ISSUER", "https://sid.example.com")
        .env("SID_RP_ID", "sid.example.com")
        .env("SID_RP_ORIGIN", "https://sid.example.com")
        .env("SID_GRPC_BIND", format!("127.0.0.1:{port}"))
        .envs(env.iter().copied());
    Server(cmd.spawn().expect("start the server"))
}

/// Waits until the server answers.
async fn connect(server: &mut Server, port: u16) -> HealthClient<Channel> {
    let deadline = Instant::now() + STARTUP_LIMIT;
    loop {
        if let Some(status) = server.0.try_wait().expect("server status") {
            panic!("the server exited during startup: {status}");
        }
        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{port}"))
            .expect("server endpoint");
        match endpoint.connect().await {
            Ok(channel) => return HealthClient::new(channel),
            // Not listening yet: retry until the deadline.
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(e) => panic!("the server did not start within {STARTUP_LIMIT:?}: {e}"),
        }
    }
}

async fn status(client: &mut HealthClient<Channel>, name: &str) -> ServingStatus {
    match client
        .check(HealthCheckRequest {
            service: name.to_string(),
        })
        .await
    {
        Ok(r) => r.into_inner().status(),
        Err(s) if s.code() == tonic::Code::NotFound => ServingStatus::ServiceUnknown,
        Err(s) => panic!("health check of {name}: {s}"),
    }
}

/// A CE service missing from the server, or served without being reported,
/// is listed with its status.
#[tokio::test]
async fn test_ce_server_serves_every_ce_service() {
    let data_dir = tempfile::tempdir().expect("data directory");
    let port = free_port();
    let mut server = start(env!("CARGO_BIN_EXE_sid"), data_dir.path(), port, &[]);
    let mut client = connect(&mut server, port).await;

    let mut not_serving = Vec::new();
    for &name in CE_SERVICES {
        let s = status(&mut client, name).await;
        if s != ServingStatus::Serving {
            not_serving.push((name, s));
        }
    }
    assert!(not_serving.is_empty(), "not served: {not_serving:?}");
}

/// Password operations are reported on their own name and turn SERVING once
/// the ZKPP verifying keys are ready, which a deployment's readiness follows;
/// the overall status a liveness probe reads is SERVING from the start.
#[tokio::test]
async fn test_password_operations_are_reported_once_ready() {
    let name = sid_authn::opaque_zkpp::setup::PASSWORD_OPERATIONS_HEALTH;
    let data_dir = tempfile::tempdir().expect("data directory");
    let port = free_port();
    let mut server = start(env!("CARGO_BIN_EXE_sid"), data_dir.path(), port, &[]);
    let mut client = connect(&mut server, port).await;
    assert_eq!(status(&mut client, "").await, ServingStatus::Serving);
    let mut watch = client
        .watch(HealthCheckRequest {
            service: name.to_string(),
        })
        .await
        .expect("watch password operations")
        .into_inner();
    let ready = tokio::time::timeout(STARTUP_LIMIT, async {
        while let Some(message) = watch.message().await.expect("status message") {
            if message.status() == ServingStatus::Serving {
                return;
            }
        }
        panic!("the stream ended before password operations were ready");
    })
    .await;
    assert!(ready.is_ok(), "password operations never became ready");
}

/// A CE server cold-started with its records on a separately running
/// CoordiNode server (`SID_STORAGE_BACKEND=coordinode`, the namespace the
/// operator created), as an operator starts the `latest` image: it publishes
/// SID's schema there, serves every CE service and answers an operation read
/// from that store; a restart over the same namespace starts again and
/// answers alike.
/// Bug prevented: the server placement passing only the storage suite, while
/// the binary's own start over it, or its restart, fails or serves nothing.
#[tokio::test]
async fn test_ce_server_cold_starts_on_a_coordinode_server() {
    // The process's TLS provider, before the HTTP client is built.
    sid_crypto::tls::aws_lc::provider()
        .install_default()
        .expect("no TLS provider is installed yet");
    let endpoint =
        std::env::var("SID_TEST_COORDINODE_URL").unwrap_or_else(|_| "http://localhost:7099".into());
    // The operator creates the installation's namespace before the first
    // start; the server never creates one.
    let namespace = format!("sid_cold_{}", uuid::Uuid::now_v7().simple());
    let mut operator = coordinode_client::CoordinodeClient::builder(endpoint.clone())
        .namespace("default")
        .build()
        .await
        .expect("the test CoordiNode server");
    operator
        .execute_cypher(format!("CREATE NAMESPACE {namespace}").as_str())
        .await
        .expect("the installation's namespace");
    let storage = [
        ("SID_STORAGE_BACKEND", "coordinode"),
        ("SID_STORAGE_COORDINODE_ENDPOINT", endpoint.as_str()),
        ("SID_STORAGE_COORDINODE_NAMESPACE", namespace.as_str()),
    ];
    let data_dir = tempfile::tempdir().expect("data directory");
    for start in ["cold start", "restart"] {
        let port = free_port();
        let http = format!("127.0.0.1:{}", free_port());
        let mut server = start_on(
            env!("CARGO_BIN_EXE_sid"),
            data_dir.path(),
            port,
            &storage,
            &[("SID_BIND", http.as_str())],
        );
        let mut client = connect(&mut server, port).await;
        let mut not_serving = Vec::new();
        for &name in CE_SERVICES {
            let s = status(&mut client, name).await;
            if s != ServingStatus::Serving {
                not_serving.push((name, s));
            }
        }
        assert!(
            not_serving.is_empty(),
            "{start}: not served: {not_serving:?}"
        );
        // The issuer the installation provisioned in that store, read back
        // through its discovery: the same on the restart.
        let discovery = reqwest::get(format!("http://{http}/.well-known/openid-configuration"))
            .await
            .unwrap_or_else(|e| panic!("{start}: discovery: {e}"));
        assert_eq!(discovery.status(), reqwest::StatusCode::OK, "{start}");
        let discovery: serde_json::Value = discovery.json().await.expect("a discovery document");
        assert_eq!(discovery["issuer"], "https://sid.example.com", "{start}");
        drop(server);
    }
}

/// On SIGTERM the server reports NOT_SERVING, so the load balancer stops
/// routing to it, and ends within the drain interval even though a stream is
/// still open (deployment rules, scale-in and rolling update).
#[cfg(unix)]
#[tokio::test]
async fn test_sigterm_reports_not_serving_and_drains_within_interval() {
    const DRAIN: Duration = Duration::from_secs(2);
    let data_dir = tempfile::tempdir().expect("data directory");
    let port = free_port();
    let mut server = start(
        env!("CARGO_BIN_EXE_sid"),
        data_dir.path(),
        port,
        &[("SID_SHUTDOWN_DRAIN_SECONDS", "2")],
    );
    let mut client = connect(&mut server, port).await;

    // A stream that never ends on its own.
    let service = pb::identity_service_server::SERVICE_NAME;
    let mut watch = client
        .watch(HealthCheckRequest {
            service: service.to_string(),
        })
        .await
        .expect("watch the health status")
        .into_inner();
    let first = watch
        .message()
        .await
        .expect("first status")
        .expect("open stream");
    assert_eq!(first.status(), ServingStatus::Serving);

    let signalled = Command::new("kill")
        .args(["-TERM", &server.0.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(signalled.success());
    let stopped_at = Instant::now();

    let next = tokio::time::timeout(DRAIN, watch.message())
        .await
        .expect("a status change before the drain interval ends")
        .expect("status message")
        .expect("stream still open");
    assert_eq!(next.status(), ServingStatus::NotServing);

    let exit = loop {
        if let Some(exit) = server.0.try_wait().expect("server status") {
            break exit;
        }
        assert!(
            stopped_at.elapsed() < DRAIN + Duration::from_secs(5),
            "the server did not stop after its drain interval"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(exit.success(), "shutdown exit status: {exit}");
}
