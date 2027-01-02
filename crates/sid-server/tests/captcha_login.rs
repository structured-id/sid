// SPDX-License-Identifier: AGPL-3.0-only
//! A sign-in asked for a CAPTCHA goes through once the challenge is solved:
//! the pass it earns answers that sign-in's retry once, from the same client,
//! and never lifts a lockout.

use crate::common;

use std::net::{IpAddr, SocketAddr};

use common::TestServices;
use common::mock_storage::MockStorage;
use sha2::{Digest, Sha256};
use sid_authn::anomaly::AnomalyDetector;
use sid_authn::captcha::{CaptchaProvider, SidPowProvider};
use sid_core::models::{AuditEntry, Principal, PrincipalType, Profile};
use sid_proto::sid::v1::auth_service_client::AuthServiceClient;
use sid_proto::sid::v1::auth_service_server::{AuthService, AuthServiceServer};
use sid_proto::sid::v1::*;
use tonic::transport::server::TcpConnectInfo;
use tonic::{Code, Request, Status};

const ADDRESS: &str = "holder@sid.example.com";

/// A request arriving over a connection from `ip`.
fn from<T>(ip: IpAddr, message: T) -> Request<T> {
    let mut request = Request::new(message);
    request.extensions_mut().insert(TcpConnectInfo {
        local_addr: None,
        remote_addr: Some(SocketAddr::new(ip, 40000)),
    });
    request
}

/// Services with one profile holding `ADDRESS`.
async fn services() -> (TestServices, Profile) {
    let holder = Profile::new(Some("holder"));
    let svc = TestServices::new(
        MockStorage::new()
            .with_system_project()
            .with_profile(holder.clone()),
    );
    svc.storage
        .save_principal(
            &Principal::new(holder.id, PrincipalType::Email, ADDRESS),
            AuditEntry::system("test", "principal").into(),
        )
        .await
        .unwrap();
    (svc, holder)
}

/// Enough attempts from `ip`, counted in the server's store, that its next
/// sign-in needs a CAPTCHA.
async fn crowd(svc: &TestServices, ip: IpAddr) {
    let detector = AnomalyDetector::ce_default(svc.storage.clone());
    for _ in 0..10 {
        detector.record_ip_attempt(ip).await.unwrap();
    }
}

/// Sign in with a fresh one-time code from `ip`, carrying `pass` if given.
async fn sign_in(
    svc: &TestServices,
    ip: IpAddr,
    pass: Option<&str>,
) -> Result<VerifyOtpResponse, Status> {
    let (pending, code) = common::issue_code(&svc.storage, ADDRESS).await;
    let mut request = from(
        ip,
        VerifyOtpRequest {
            code,
            otp_session_id: common::otp_session(pending.session_id),
        },
    );
    if let Some(pass) = pass {
        request
            .metadata_mut()
            .insert("captcha-pass", pass.parse().unwrap());
    }
    svc.auth.verify_otp(request).await.map(|r| r.into_inner())
}

/// The challenge identifier a refused sign-in carries: reason
/// CAPTCHA_REQUIRED and the challenge as a typed `CaptchaChallenge` detail,
/// never in the status message.
fn challenge_of(refusal: &Status) -> String {
    assert_eq!(refusal.code(), Code::FailedPrecondition, "{refusal:?}");
    let (reason, _, _) =
        sid_infra::grpc_error::extract_error_info(refusal).expect("ErrorInfo detail");
    assert_eq!(reason, "CAPTCHA_REQUIRED", "{refusal:?}");
    assert!(
        !refusal.message().contains("challenge_id"),
        "the challenge travels as a detail, not in the message: {refusal:?}"
    );
    let rpc_status =
        <tonic_types::Status as prost::Message>::decode(refusal.details()).expect("status");
    let detail = rpc_status
        .details
        .iter()
        .find(|d| d.type_url == "type.googleapis.com/sid.v1.common.CaptchaChallenge")
        .unwrap_or_else(|| panic!("no CaptchaChallenge detail: {refusal:?}"));
    let challenge =
        <sid_proto::sid::v1::CaptchaChallenge as prost::Message>::decode(detail.value.as_slice())
            .expect("CaptchaChallenge");
    assert_eq!(challenge.kind, CaptchaKind::SidPow as i32);
    assert!(challenge.difficulty > 0);
    challenge.challenge_id
}

/// A nonce meeting the 4-bit proof of work of `challenge_id`.
fn solve(challenge_id: &str) -> String {
    let prefix = challenge_id.split(':').next().unwrap();
    (0u64..)
        .map(|n| n.to_string())
        .find(|nonce| Sha256::digest(format!("{prefix}{nonce}").as_bytes())[0] & 0xF0 == 0)
        .unwrap()
}

/// Solve the challenge `challenge_id` from `ip` and return the pass it earns.
async fn earn_pass(svc: &TestServices, ip: IpAddr, challenge_id: &str) -> Result<String, Status> {
    svc.auth
        .verify_captcha(from(
            ip,
            VerifyCaptchaRequest {
                challenge_id: challenge_id.to_owned(),
                token: solve(challenge_id),
            },
        ))
        .await
        .map(|r| r.into_inner().bypass_token)
}

/// Two replicas over one database with one profile holding `ADDRESS`.
async fn replicas() -> (TestServices, TestServices, Profile) {
    let holder = Profile::new(Some("holder"));
    let (a, b) = TestServices::replicas(
        MockStorage::new()
            .with_system_project()
            .with_profile(holder.clone()),
    )
    .await;
    a.storage
        .save_principal(
            &Principal::new(holder.id, PrincipalType::Email, ADDRESS),
            AuditEntry::system("test", "principal").into(),
        )
        .await
        .unwrap();
    (a, b, holder)
}

/// The replica's auth service on a listener of its own, with the layers a
/// server's gRPC port puts in front of it when no proxy is named, so the
/// client address is the connection's peer. Returns the URL.
async fn listen(replica: &TestServices) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth = AuthServiceServer::from_arc(replica.auth.clone());
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .accept_http1(true)
            .layer(tonic_web::GrpcWebLayer::new())
            .layer(sid_infra::authn::operation::OperationContextLayer)
            .add_service(auth)
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
            .await
            .unwrap()
    });
    format!("http://{addr}")
}

/// A client on a new connection to `url`: every step of a test reconnects.
async fn connect(url: &str) -> AuthServiceClient<tonic::transport::Channel> {
    AuthServiceClient::connect(url.to_owned()).await.unwrap()
}

/// Sign in over a new connection to `url` with a code issued now, carrying
/// `pass` if given.
async fn sign_in_at(
    svc: &TestServices,
    url: &str,
    pass: Option<&str>,
) -> Result<VerifyOtpResponse, Status> {
    let (pending, code) = common::issue_code(&svc.storage, ADDRESS).await;
    let mut request = Request::new(VerifyOtpRequest {
        code,
        otp_session_id: common::otp_session(pending.session_id),
    });
    if let Some(pass) = pass {
        request
            .metadata_mut()
            .insert("captcha-pass", pass.parse().unwrap());
    }
    connect(url)
        .await
        .verify_otp(request)
        .await
        .map(|r| r.into_inner())
}

/// Solve `challenge_id` over a new connection to `url`; the pass it earns.
async fn earn_pass_at(url: &str, challenge_id: &str) -> Result<String, Status> {
    connect(url)
        .await
        .verify_captcha(VerifyCaptchaRequest {
            challenge_id: challenge_id.to_owned(),
            token: solve(challenge_id),
        })
        .await
        .map(|r| r.into_inner().bypass_token)
}

/// Guessed codes over RPC to `url`, each on a new connection, for code
/// sessions the server never issued, until the client address has as many
/// failed attempts as ask for a CAPTCHA (the CE credential-stuffing
/// threshold). Issuing real codes for one address is itself rate limited, so
/// a guesser's failures are the ones counted here.
async fn fail_codes_at(url: &str) {
    for _ in 0..10 {
        let refusal = connect(url)
            .await
            .verify_otp(VerifyOtpRequest {
                code: "000000".to_owned(),
                otp_session_id: common::otp_session(uuid::Uuid::now_v7()),
            })
            .await
            .unwrap_err();
        let (reason, _, _) =
            sid_infra::grpc_error::extract_error_info(&refusal).expect("ErrorInfo detail");
        assert_ne!(reason, "CAPTCHA_REQUIRED", "{refusal:?}");
    }
}

/// A client asked for a CAPTCHA by one replica solves it on the other and
/// signs in on the first, every step a new connection to a real listener:
/// the challenge, the pass it earns and the attempts counted for the address
/// are the deployment's, not one process's. The spent pass then answers
/// nothing on the second replica either.
#[tokio::test]
async fn a_captcha_asked_by_one_replica_is_answered_through_another() {
    let (a, b, holder) = replicas().await;
    let (url_a, url_b) = (listen(&a).await, listen(&b).await);
    fail_codes_at(&url_a).await;

    let challenge = challenge_of(&sign_in_at(&a, &url_a, None).await.unwrap_err());
    let pass = earn_pass_at(&url_b, &challenge).await.unwrap();
    let signed_in = sign_in_at(&a, &url_a, Some(&pass)).await.unwrap();
    assert!(signed_in.verified);

    let again = sign_in_at(&b, &url_b, Some(&pass)).await.unwrap_err();
    challenge_of(&again);
    assert_eq!(b.storage.list_sessions(&holder.id).await.unwrap().len(), 1);
}

/// Failed sign-ins over RPC on one replica ask the other for a CAPTCHA: a
/// client moving to a new connection and another replica meets the same
/// count for its address.
#[tokio::test]
async fn attempts_counted_on_one_replica_ask_the_other_for_a_captcha() {
    let (a, b, _) = replicas().await;
    let (url_a, url_b) = (listen(&a).await, listen(&b).await);
    fail_codes_at(&url_a).await;

    challenge_of(&sign_in_at(&b, &url_b, None).await.unwrap_err());
}

/// Asked for a CAPTCHA, solve it and retry with the pass: the sign-in goes
/// through. No sign-in path used to accept the pass, so a user asked for a
/// CAPTCHA could never sign in.
#[tokio::test]
async fn solved_captcha_lets_the_sign_in_through() {
    let (svc, holder) = services().await;
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    crowd(&svc, ip).await;

    let challenge = challenge_of(&sign_in(&svc, ip, None).await.unwrap_err());
    let pass = earn_pass(&svc, ip, &challenge).await.unwrap();
    let signed_in = sign_in(&svc, ip, Some(&pass)).await.unwrap();

    assert!(signed_in.verified);
    let sessions = svc.storage.list_sessions(&holder.id).await.unwrap();
    assert_eq!(sessions.len(), 1);
}

/// A sign-in admitted on a trusted issuer's evidence goes through the same
/// CAPTCHA: asked for one, the retry carrying the solved challenge's pass
/// signs the Profile in. Without reading the pass, the retry was asked again.
#[tokio::test]
async fn solved_captcha_lets_an_admitted_sign_in_through() {
    let (svc, holder) = services().await;
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    crowd(&svc, ip).await;
    let authentication = sid_core::models::session::AcceptedEvidence::new(
        Some("urn:sid:acr:basic"),
        vec!["pwd".into()],
        jiff::Timestamp::now(),
    )
    .authentication(jiff::Timestamp::now())
    .unwrap();
    let assignment = common::federated_assignment(svc.storage.as_ref(), holder.id).await;

    let refusal = svc
        .auth
        .complete_admitted_sign_in(
            &svc.issuer,
            &from(ip, ()),
            &holder,
            assignment,
            None,
            &authentication,
            Some("ops-bff"),
            None,
        )
        .await
        .err()
        .expect("asked for a CAPTCHA");
    let challenge = challenge_of(&refusal);
    let pass = earn_pass(&svc, ip, &challenge).await.unwrap();
    let mut retry = from(ip, ());
    retry
        .metadata_mut()
        .insert("captcha-pass", pass.parse().unwrap());
    svc.auth
        .complete_admitted_sign_in(
            &svc.issuer,
            &retry,
            &holder,
            assignment,
            None,
            &authentication,
            Some("ops-bff"),
            None,
        )
        .await
        .expect("the solved challenge lets it through");
    assert_eq!(
        svc.storage.list_sessions(&holder.id).await.unwrap().len(),
        1
    );
}

/// An admitted sign-in that solved its CAPTCHA.
struct Admitted {
    svc: TestServices,
    holder: Profile,
    assignment: sid_core::models::PrincipalAssignmentFence,
    authentication: sid_core::models::session::SessionAuthentication,
    pass: String,
}

/// An admitted sign-in that solved its CAPTCHA, signed in through
/// `operation` from `ip`.
async fn admitted_with_captcha(ip: IpAddr, operation: &'static str) -> Admitted {
    let (svc, holder) = services().await;
    crowd(&svc, ip).await;
    let authentication = sid_core::models::session::AcceptedEvidence::new(
        Some("urn:sid:acr:basic"),
        vec!["pwd".into()],
        jiff::Timestamp::now(),
    )
    .authentication(jiff::Timestamp::now())
    .unwrap();
    let assignment = common::federated_assignment(svc.storage.as_ref(), holder.id).await;
    let refusal = svc
        .auth
        .complete_admitted_sign_in(
            &svc.issuer,
            &from(ip, ()),
            &holder,
            assignment,
            None,
            &authentication,
            Some("ops-bff"),
            Some(completion(operation)),
        )
        .await
        .err()
        .expect("asked for a CAPTCHA");
    let pass = earn_pass(&svc, ip, &challenge_of(&refusal)).await.unwrap();
    svc.auth
        .complete_admitted_sign_in(
            &svc.issuer,
            &with_pass(ip, &pass),
            &holder,
            assignment,
            None,
            &authentication,
            Some("ops-bff"),
            Some(completion(operation)),
        )
        .await
        .expect("the solved challenge lets it through");
    Admitted {
        svc,
        holder,
        assignment,
        authentication,
        pass,
    }
}

fn completion(operation: &str) -> sid_server::grpc::auth_service::AdmittedCompletion<'_> {
    sid_server::grpc::auth_service::AdmittedCompletion {
        operation,
        deadline: jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10),
        continuation: "https://sid.example.com/oauth2/authorize?client_id=ops-bff&request_uri=r",
        own_profile: true,
        disclosure: None,
        repeat_only: false,
        held_from: None,
        invitation: None,
    }
}

fn with_pass(ip: IpAddr, pass: &str) -> Request<()> {
    let mut request = from(ip, ());
    request
        .metadata_mut()
        .insert("captcha-pass", pass.parse().unwrap());
    request
}

/// The response of an admitted sign-in that solved its CAPTCHA is lost: the
/// repeat of its operation from the same client gets the same session,
/// without another challenge. Before, the spent pass answered nothing and
/// the repeat was asked for a CAPTCHA while the address stayed crowded.
#[tokio::test]
async fn a_lost_admitted_response_needs_no_second_captcha() {
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    let a = admitted_with_captcha(ip, "entry-captcha").await;

    a.svc
        .auth
        .complete_admitted_sign_in(
            &a.svc.issuer,
            &with_pass(ip, &a.pass),
            &a.holder,
            a.assignment,
            None,
            &a.authentication,
            Some("ops-bff"),
            Some(completion("entry-captcha")),
        )
        .await
        .expect("delivered again without another challenge");
    assert_eq!(
        a.svc
            .storage
            .list_sessions(&a.holder.id)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// The admission answers a CAPTCHA only for the client it was solved from:
/// a repeat of the operation from another crowded address is asked for one.
#[tokio::test]
async fn an_admitted_repeat_from_elsewhere_still_needs_a_captcha() {
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    let elsewhere: IpAddr = "203.0.113.9".parse().unwrap();
    let a = admitted_with_captcha(ip, "entry-elsewhere").await;
    crowd(&a.svc, elsewhere).await;

    let refusal = a
        .svc
        .auth
        .complete_admitted_sign_in(
            &a.svc.issuer,
            &from(elsewhere, ()),
            &a.holder,
            a.assignment,
            None,
            &a.authentication,
            Some("ops-bff"),
            Some(completion("entry-elsewhere")),
        )
        .await
        .err()
        .expect("asked for a CAPTCHA");
    challenge_of(&refusal);
}

/// A pass answers one sign-in: the next one needs a new CAPTCHA.
#[tokio::test]
async fn pass_is_single_use() {
    let (svc, _) = services().await;
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    crowd(&svc, ip).await;

    let challenge = challenge_of(&sign_in(&svc, ip, None).await.unwrap_err());
    let pass = earn_pass(&svc, ip, &challenge).await.unwrap();
    sign_in(&svc, ip, Some(&pass)).await.unwrap();

    challenge_of(&sign_in(&svc, ip, Some(&pass)).await.unwrap_err());
}

/// A pass earned from one client does not answer a sign-in from another.
/// The old pass was bound to nothing and worked from anywhere.
#[tokio::test]
async fn pass_does_not_travel_to_another_client() {
    let (svc, _) = services().await;
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    let elsewhere: IpAddr = "203.0.113.9".parse().unwrap();
    crowd(&svc, ip).await;
    crowd(&svc, elsewhere).await;

    let challenge = challenge_of(&sign_in(&svc, ip, None).await.unwrap_err());
    let pass = earn_pass(&svc, ip, &challenge).await.unwrap();

    challenge_of(&sign_in(&svc, elsewhere, Some(&pass)).await.unwrap_err());
}

/// A solved CAPTCHA does not lift a lockout: the old pass skipped every
/// anomaly rule, the lockout included.
#[tokio::test]
async fn pass_does_not_lift_a_lockout() {
    let (svc, holder) = services().await;
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    crowd(&svc, ip).await;
    let challenge = challenge_of(&sign_in(&svc, ip, None).await.unwrap_err());
    let pass = earn_pass(&svc, ip, &challenge).await.unwrap();

    let detector = AnomalyDetector::ce_default(svc.storage.clone());
    for _ in 0..5 {
        detector
            .record_failed_attempt(&holder.id.to_string())
            .await
            .unwrap();
    }

    let refusal = sign_in(&svc, ip, Some(&pass)).await.unwrap_err();
    assert_eq!(refusal.code(), Code::ResourceExhausted, "{refusal:?}");
    // The lockout names its limit and how long it lasts at most.
    use tonic_types::StatusExt;
    let details = refusal.get_error_details();
    assert_eq!(details.error_info().unwrap().reason, "RATE_LIMIT_EXCEEDED");
    assert_eq!(
        details.quota_failure().unwrap().violations[0].subject,
        "sign_in_attempts"
    );
    assert_eq!(
        details.retry_info().unwrap().retry_delay,
        Some(std::time::Duration::from_secs(900))
    );
}

/// One solution earns one pass: the same solved challenge is refused the
/// second time, though the proof of work itself is still within its TTL.
#[tokio::test]
async fn solution_counts_once() {
    let (svc, _) = services().await;
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    crowd(&svc, ip).await;
    let challenge = challenge_of(&sign_in(&svc, ip, None).await.unwrap_err());

    earn_pass(&svc, ip, &challenge).await.unwrap();
    let refusal = earn_pass(&svc, ip, &challenge).await.unwrap_err();
    assert_spent_challenge(&refusal);
}

/// A challenge that earns no pass is a spent ceremony: the client asks for
/// a new one (INVALID_STATE), the solution is not malformed.
fn assert_spent_challenge(refusal: &Status) {
    use tonic_types::StatusExt;
    assert_eq!(refusal.code(), Code::FailedPrecondition, "{refusal:?}");
    let details = refusal.get_error_details();
    assert_eq!(details.error_info().unwrap().reason, "INVALID_STATE");
    let violation = &details.precondition_failure().unwrap().violations[0];
    assert_eq!(violation.r#type, "CEREMONY_STATE");
    assert_eq!(violation.subject, "CAPTCHA");
}

/// A challenge no sign-in was asked, even one validly signed by this
/// deployment, earns no pass.
#[tokio::test]
async fn unasked_challenge_earns_nothing() {
    let (svc, _) = services().await;
    let ip: IpAddr = "198.51.100.7".parse().unwrap();
    let challenge = SidPowProvider::new([0u8; 32], 4, 300).create_challenge();

    let refusal = earn_pass(&svc, ip, &challenge.challenge_id)
        .await
        .unwrap_err();
    assert_spent_challenge(&refusal);
}
