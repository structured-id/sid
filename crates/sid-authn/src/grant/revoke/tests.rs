// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use sid_storage::sqlite::SqliteBackend;

/// A value no refresh token of the issuer has ends nothing and is no error
/// (RFC 7009 §2.2): an access token, a token of another issuer and a repeat
/// of a revocation alike. The other outcomes need an issued grant and run
/// through the token endpoint's own tests.
#[tokio::test]
async fn an_unknown_value_is_not_a_refresh_token() {
    let store = SqliteBackend::new_in_memory().await.unwrap();
    assert_eq!(
        refresh_grant(&store, "client", "not-a-refresh-token")
            .await
            .unwrap(),
        RefreshRevocation::NotARefreshToken
    );
}
