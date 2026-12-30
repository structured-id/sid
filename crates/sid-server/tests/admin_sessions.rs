// SPDX-License-Identifier: AGPL-3.0-only
//! The administrator's session service: only an administrator lists or ends
//! sessions; ending an application's sessions ends exactly those, answers a
//! retry with the first count and stops their tokens at once; ending every
//! session takes the exact confirmation and changes nothing without it.

use crate::common;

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

/// The application session granted from `idp`, as a code redeems it.
fn granted(idp: &Session, client: &str) -> Session {
    let mut app = session_of_owner(idp.profile_id, Some(client));
    app = app.with_grant_authentication(&idp.grant_authentication());
    app
}

fn session_of_owner(owner: sid_core::models::ProfileId, client: Option<&str>) -> Session {
    let mut session = Session::new(
        owner,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.client_id = client.map(str::to_owned);
    session
}

/// An application's sessions granted from sign-ins another provider made
/// are single sign-on in the listing and under its SSO filter, the
/// application's filter included, whatever methods they carry: an
/// upstream provider's (none) and a trusted issuer's attesting a password.
/// The same password verified locally lists as a password and is not under
/// the SSO filter. Bug prevented: SSO read only from a `fed` method nothing
/// records, so these sessions listed as unspecified or as local passwords.
#[tokio::test]
async fn single_sign_on_sessions_list_and_filter_as_sso() {
    use sid_core::models::ExternalSignIn;
    use sid_proto::sid::v1::admin::SessionAuthMethod;
    let user = Profile::new(Some("holder"));
    let admin = Profile::new(Some("admin"));
    let idp = |external: Option<ExternalSignIn>, amr: &[&str]| {
        let mut s = session_of_owner(user.id, None);
        s.external_sign_in = external;
        s.amr = amr.iter().map(|m| m.to_string()).collect();
        s
    };
    let upstream = granted(&idp(Some(ExternalSignIn::Upstream), &[]), "rp-a");
    let federated = granted(&idp(Some(ExternalSignIn::Federated), &["pwd"]), "rp-a");
    let local = granted(&idp(None, &["pwd"]), "rp-a");
    let elsewhere = granted(&idp(Some(ExternalSignIn::Upstream), &[]), "rp-b");
    let storage = MockStorage::new()
        .with_profile(user.clone())
        .with_profile(admin.clone())
        .with_session(upstream.clone())
        .with_session(federated.clone())
        .with_session(local.clone())
        .with_session(elsewhere.clone());
    let svc = TestServices::new(storage);
    let token = issue_admin_token(&svc.jwt, admin.id);
    let list = |filter: AdminListSessionsRequest| {
        let svc = &svc;
        let token = token.clone();
        async move {
            svc.admin
                .list_sessions(bearer(filter, &token))
                .await
                .unwrap()
                .into_inner()
                .sessions
        }
    };

    let rows = list(AdminListSessionsRequest {
        client_id: "rp-a".into(),
        ..Default::default()
    })
    .await;
    let method_of = |session: &Session| {
        rows.iter()
            .find(|r| r.session_id == Some(session.id.into()))
            .map(|r| r.auth_method())
    };
    assert_eq!(method_of(&upstream), Some(SessionAuthMethod::Sso));
    assert_eq!(method_of(&federated), Some(SessionAuthMethod::Sso));
    assert_eq!(method_of(&local), Some(SessionAuthMethod::Password));

    let sso = list(AdminListSessionsRequest {
        client_id: "rp-a".into(),
        auth_method: SessionAuthMethod::Sso as i32,
        ..Default::default()
    })
    .await;
    assert_eq!(sso.len(), 2, "{sso:?}");
    for session in [&upstream, &federated] {
        assert!(
            sso.iter().any(|r| r.session_id == Some(session.id.into())),
            "{sso:?}"
        );
    }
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

/// Sessions list the address they were opened from as its bytes, absent when
/// none was recorded, in the administrator's listing and the holder's own;
/// the filter takes the same value and refuses one of another length. Bug
/// prevented: an unknown address shown as an empty value, or a malformed
/// filter listing every session as if it matched.
#[tokio::test]
async fn sessions_list_and_filter_by_the_address_as_bytes() {
    use sid_proto::sid::v1::{ListSessionsRequest, common::IpAddress};
    let user = Profile::new(Some("holder"));
    let admin = Profile::new(Some("admin"));
    let from = |ip: Option<&str>| {
        let mut session = session_of(&user, Some("rp-a"));
        session.ip_address = ip.map(|ip| ip.parse().unwrap());
        session
    };
    let (v4, v6, unknown) = (from(Some("203.0.113.7")), from(Some("::1")), from(None));
    let svc = TestServices::new(
        MockStorage::new()
            .with_profile(user.clone())
            .with_profile(admin.clone())
            .with_session(v4.clone())
            .with_session(v6.clone())
            .with_session(unknown.clone()),
    );
    let token = issue_admin_token(&svc.jwt, admin.id);
    let bytes = |value: &[u8]| {
        Some(IpAddress {
            value: value.to_vec(),
        })
    };
    let mut loopback = [0; 16];
    loopback[15] = 1;
    let expected = [
        (&v4, bytes(&[203, 0, 113, 7])),
        (&v6, bytes(&loopback)),
        (&unknown, None),
    ];

    let list = |ip_address: Option<IpAddress>| {
        svc.admin.list_sessions(bearer(
            AdminListSessionsRequest {
                ip_address,
                ..Default::default()
            },
            &token,
        ))
    };
    let all = list(None).await.unwrap().into_inner().sessions;
    let own_token = issue_token(&svc.jwt, &user, &["openid".to_string()]);
    let own = svc
        .identity
        .list_sessions(bearer(
            ListSessionsRequest {
                profile_id: Some(user.id.into()),
            },
            &own_token,
        ))
        .await
        .unwrap()
        .into_inner()
        .sessions;
    for (session, address) in &expected {
        let id = Some(session.id.into());
        let listed = all.iter().find(|s| s.session_id == id).unwrap();
        assert_eq!(listed.ip_address, *address);
        let listed = own.iter().find(|s| s.id == id).unwrap();
        assert_eq!(listed.ip_address, *address);
    }

    let found = list(bytes(&[203, 0, 113, 7])).await.unwrap().into_inner();
    assert_eq!(found.sessions.len(), 1);
    assert_eq!(found.sessions[0].session_id, Some(v4.id.into()));
    for malformed in [&b""[..], b"203.0.113.7"] {
        let refused = list(bytes(malformed)).await.unwrap_err();
        assert_eq!(refused.code(), Code::InvalidArgument);
    }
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
