// SPDX-License-Identifier: AGPL-3.0-only
//! Revoking a refresh token at the served revocation endpoint, on a real
//! storage engine: the grant ends in one transition, the sign-in session it
//! came from stays usable, a grant made afterwards survives a repeat of the
//! revocation, and the ended session owes its relying party one logout.

#![cfg(feature = "http")]

use crate::common;
use crate::served_issuer::{CLIENT, ServedIssuer, serve, tokens};

use std::sync::Arc;

use serde_json::Value;
use sid_core::models::{AuditEntry, LOGOUT_DELIVERY_KIND, Profile};
use sid_plugin::{StorageBackend, WorkStore};
use sid_storage::sqlite::SqliteBackend;

/// An installation on SQLite serving its issuer over HTTP, with a relying
/// party that registered a back-channel logout endpoint and a holder who
/// approved it and is signed in.
struct Served {
    sqlite: Arc<SqliteBackend>,
    issuer: ServedIssuer,
    _dir: tempfile::TempDir,
}

async fn served() -> Served {
    let dir = tempfile::tempdir().expect("data directory");
    let sqlite = Arc::new(
        SqliteBackend::new(dir.path().join("sid.db").to_str().expect("UTF-8 path"))
            .await
            .expect("SQLite store"),
    );
    let mut client = common::test_client();
    client.backchannel_logout_uri = Some("https://app.sid.example.com/logout".into());
    let holder = Profile::new(Some("holder"));
    sqlite
        .create_profile(&holder, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let issuer = serve(
        sqlite.clone(),
        Arc::new(sqlite.history_keys()),
        client,
        holder,
    )
    .await;
    common::consented(issuer.storage.as_ref(), issuer.profile.id, CLIENT).await;
    Served {
        sqlite,
        issuer,
        _dir: dir,
    }
}

impl Served {
    /// The revocation endpoint's answer to the relying party revoking `token`.
    async fn revoke(&self, token: &str) -> reqwest::Response {
        self.issuer
            .post(
                "revoke",
                &[
                    ("token", token),
                    ("token_type_hint", "refresh_token"),
                    ("client_id", CLIENT),
                ],
            )
            .await
    }

    /// The status UserInfo answers the access token `access` with.
    async fn user_info(&self, access: &str) -> u16 {
        self.issuer.user_info(access).await.status().as_u16()
    }

    /// How many back-channel logouts the installation owes.
    async fn logouts_owed(&self) -> usize {
        self.sqlite
            .export_work()
            .await
            .unwrap()
            .iter()
            .filter(|work| work.record.kind.as_str() == LOGOUT_DELIVERY_KIND)
            .count()
    }

    /// How many audit records carry `action`.
    async fn audited(&self, action: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_records WHERE action = ?")
            .bind(action)
            .fetch_one(self.sqlite.pool())
            .await
            .unwrap()
    }
}

/// The relying party revokes its current refresh token after a rotation, does
/// not see the answer, signs the holder in again and repeats the revocation.
/// The first request ends the grant: its access tokens are refused and
/// neither refresh token renews. The holder's sign-in session still
/// authorizes a new grant, which the repeated revocation leaves usable. The
/// ended session owes one logout across both requests, and the revocation is
/// audited as `token.revoke`, never as a reused token.
#[tokio::test]
async fn a_revoked_grant_ends_once_and_leaves_the_sign_in() {
    let served = served().await;

    let first = served.issuer.grant("openid").await;
    let rotated = tokens(served.issuer.refresh(&first.refresh).await).await;
    assert_eq!(served.user_info(&first.access).await, 200);
    assert_eq!(served.user_info(&rotated.access).await, 200);
    assert_eq!(served.logouts_owed().await, 0);

    // The revocation whose answer the relying party does not use.
    assert_eq!(served.revoke(&rotated.refresh).await.status(), 200);

    // The sign-in session is still good for a new grant of the same client.
    let later = served.issuer.grant("openid").await;

    // The relying party repeats the request it got no answer to.
    let repeated = served.revoke(&rotated.refresh).await;
    assert_eq!(repeated.status(), 200);
    assert!(repeated.bytes().await.unwrap().is_empty());

    for (name, access) in [("first", &first.access), ("rotated", &rotated.access)] {
        assert_eq!(
            served.user_info(access).await,
            401,
            "the revoked grant's {name} access token still authorizes"
        );
    }
    for (name, refresh) in [
        ("current", &rotated.refresh),
        ("predecessor", &first.refresh),
    ] {
        let refused = served.issuer.refresh(refresh).await;
        assert_eq!(refused.status(), 400, "{name}");
        let body: Value = refused.json().await.unwrap();
        assert_eq!(body["error"], "invalid_grant", "{name}: {body}");
    }

    assert_eq!(
        served.user_info(&later.access).await,
        200,
        "the grant made after the revocation ended with its repeat"
    );
    tokens(served.issuer.refresh(&later.refresh).await).await;

    assert_eq!(
        served.logouts_owed().await,
        1,
        "the ended session owes its relying party exactly one logout"
    );
    assert_eq!(served.audited("token.revoke").await, 1);
    assert_eq!(served.audited("token.reuse").await, 0);
}
