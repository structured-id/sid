// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use sid_storage::sqlite::SqliteBackend;

/// A value that is neither an access token of the issuer nor a refresh
/// token it holds ends nothing and is no error (RFC 7009 §2.2): a token of
/// another issuer and a repeat of a revocation alike. The other outcomes
/// need an issued grant and run through the token endpoints' own tests.
#[tokio::test]
async fn an_unknown_value_ends_nothing() {
    let store = SqliteBackend::new_in_memory().await.unwrap();
    let verifier = IssuerVerifier::new("https://sid.example.com".into(), Vec::new());
    assert_eq!(
        revocation(&store, &verifier, "client", "not-a-token")
            .await
            .unwrap(),
        Revocation::Nothing
    );
}
