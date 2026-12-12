// SPDX-License-Identifier: AGPL-3.0-only
//! The administrator's session service: only an administrator lists or ends
//! sessions; ending an application's sessions ends exactly those, answers a
//! retry with the first count and stops their tokens at once; ending every
//! session takes the exact confirmation and changes nothing without it.

mod common;

use common::mock_storage::MockStorage;
use common::{
    TestServices, issue_admin_token, issue_token, issue_token_with_session, name_command,
    name_new_command,
};
use sid_core::models::{Profile, Session};
use sid_proto::sid::v1::admin::session_service_server::SessionService;
use sid_proto::sid::v1::admin::{
    AdminListSessionsRequest, AdminRevokeSessionRequest, RevokeApplicationSessionsRequest,
    RevokeRealmSessionsRequest,
};
use sid_proto::sid::v1::identity_service_server::IdentityService;
use sid_proto::sid::v1::{GetProfileRequest, get_profile_request};
use tonic::{Code, Request};

fn bearer<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}

/// `msg` as a new keyed command of the bearer of `token`.
fn command<T>(msg: T, token: &str) -> Request<T> {
    let mut req = bearer(msg, token);
    name_new_command(req.metadata_mut());
    req
}

/// A user holding one session of client `rp-a`, one of `rp-b` and one IdP
/// session, and an administrator.
struct Fixture {
    svc: TestServices,
    user: Profile,
    of_a: Session,
    of_b: Session,
    idp: Session,
    admin_token: String,
}

fn session_of(user: &Profile, client: Option<&str>) -> Session {
    let mut session = Session::new(
        user.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.client_id = client.map(str::to_owned);
    session
}

async fn fixture() -> Fixture {
    let user = Profile::new(Some("holder"));
    let admin = Profile::new(Some("admin"));
    let of_a = session_of(&user, Some("rp-a"));
    let of_b = session_of(&user, Some("rp-b"));
    let idp = session_of(&user, None);
    let storage = MockStorage::new()
        .with_profile(user.clone())
        .with_profile(admin.clone())
        .with_session(of_a.clone())
        .with_session(of_b.clone())
        .with_session(idp.clone());
    let svc = TestServices::new(storage);
    let admin_token = issue_admin_token(&svc.jwt, admin.id);
    Fixture {
        svc,
        user,
        of_a,
        of_b,
        idp,
        admin_token,
    }
}

/// A user who is no administrator is refused listing and ending sessions,
/// and nothing ends.
#[tokio::test]
async fn a_non_administrator_is_refused() {
    let f = fixture().await;
    let token = issue_token(&f.svc.jwt, &f.user, &["openid".to_string()]);
    let list = f
        .svc
        .admin
        .list_sessions(bearer(AdminListSessionsRequest::default(), &token))
        .await
        .expect_err("not an administrator");
    assert_eq!(list.code(), Code::PermissionDenied);
    let all = f
        .svc
        .admin
        .revoke_realm_sessions(command(
            RevokeRealmSessionsRequest {
                confirmation: "REVOKE ALL SESSIONS".into(),
            },
            &token,
        ))
        .await
        .expect_err("not an administrator");
    assert_eq!(all.code(), Code::PermissionDenied);
    assert!(f.svc.storage.get_session(f.idp.id).await.unwrap().is_some());
}

/// Ending every session without the exact confirmation is refused on the
/// field and ends none.
#[tokio::test]
async fn ending_every_session_needs_the_exact_confirmation() {
    let f = fixture().await;
    let err = f
        .svc
        .admin
        .revoke_realm_sessions(command(
            RevokeRealmSessionsRequest {
                confirmation: "revoke all sessions".into(),
            },
            &f.admin_token,
        ))
        .await
        .expect_err("wrong confirmation");
    assert_eq!(err.code(), Code::InvalidArgument);
    for id in [f.of_a.id, f.of_b.id, f.idp.id] {
        assert!(f.svc.storage.get_session(id).await.unwrap().is_some());
    }
}

/// Ending an application's sessions ends exactly those, a retry of the same
/// command answers the first count, and the ended session's access token is
/// refused at once.
#[tokio::test]
async fn ending_an_applications_sessions_ends_those_and_stops_their_tokens() {
    let f = fixture().await;
    let (user_token, _) =
        issue_token_with_session(&f.svc.jwt, &f.user, &["openid".to_string()], f.of_a.clone());
    let request = || {
        let mut req = bearer(
            RevokeApplicationSessionsRequest {
                client_id: "rp-a".into(),
            },
            &f.admin_token,
        );
        name_command(req.metadata_mut(), "5b1f0c2e-7d7e-4a2e-9a55-1c3c9d1d2f10");
        req
    };

    let first = f
        .svc
        .admin
        .revoke_application_sessions(request())
        .await
        .expect("administrator ends the application's sessions")
        .into_inner();
    assert_eq!(first.revoked_count, 1);
    assert!(
        f.svc
            .storage
            .get_session(f.of_a.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f.svc
            .storage
            .get_session(f.of_b.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(f.svc.storage.get_session(f.idp.id).await.unwrap().is_some());

    let retry = f
        .svc
        .admin
        .revoke_application_sessions(request())
        .await
        .expect("a retry answers as the first")
        .into_inner();
    assert_eq!(retry.revoked_count, 1);

    let refused = f
        .svc
        .identity
        .get_profile(bearer(
            GetProfileRequest {
                identifier: Some(get_profile_request::Identifier::Id(f.user.id.into())),
            },
            &user_token,
        ))
        .await
        .expect_err("the ended session's token");
    assert_eq!(refused.code(), Code::Unauthenticated);
}

/// The listing shows the active sessions with who holds them, narrowed by
/// client; ending one session leaves it out, and ending it again answers as
/// the first.
#[tokio::test]
async fn the_listing_shows_sessions_and_one_can_be_ended() {
    let f = fixture().await;
    let all = f
        .svc
        .admin
        .list_sessions(bearer(AdminListSessionsRequest::default(), &f.admin_token))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.total_count, 3);
    assert!(all.next_page_token.is_empty());
    assert!(all.sessions.iter().all(|s| s.display_name == "holder"));

    let of_b = f
        .svc
        .admin
        .list_sessions(bearer(
            AdminListSessionsRequest {
                client_id: "rp-b".into(),
                ..Default::default()
            },
            &f.admin_token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(of_b.total_count, 1);
    assert_eq!(of_b.sessions[0].client_id, "rp-b");

    for _ in 0..2 {
        f.svc
            .admin
            .revoke_session(bearer(
                AdminRevokeSessionRequest {
                    session_id: Some(f.of_b.id.into()),
                },
                &f.admin_token,
            ))
            .await
            .expect("ending a session, then again");
    }
    let left = f
        .svc
        .admin
        .list_sessions(bearer(AdminListSessionsRequest::default(), &f.admin_token))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(left.total_count, 2);
}

/// Pages follow their token: two sessions a page give two pages, the second
/// without a next token, together listing every session once.
#[tokio::test]
async fn pages_follow_their_token() {
    let f = fixture().await;
    let page = |token: String| AdminListSessionsRequest {
        page_size: 2,
        page_token: token,
        ..Default::default()
    };
    let first = f
        .svc
        .admin
        .list_sessions(bearer(page(String::new()), &f.admin_token))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(first.sessions.len(), 2);
    assert!(!first.next_page_token.is_empty());
    let second = f
        .svc
        .admin
        .list_sessions(bearer(page(first.next_page_token), &f.admin_token))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(second.sessions.len(), 1);
    assert!(second.next_page_token.is_empty());
    let ids: std::collections::HashSet<String> = first
        .sessions
        .iter()
        .chain(&second.sessions)
        .map(|s| format!("{:?}", s.session_id))
        .collect();
    assert_eq!(ids.len(), 3, "every session listed once");
}
