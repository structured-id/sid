// SPDX-License-Identifier: AGPL-3.0-only
//! Replacing a client's secret.

use super::tests::{installation_over, web_client};
use super::*;
use crate::test_support::{keys, member, operation, stored_profile};

/// An installation with its project, and the calls these tests make of it.
struct Installation {
    projects: Projects,
    admin: Caller,
    project: Option<sid_ids_proto::ProjectId>,
    storage: Arc<dyn StorageBackend>,
}

impl Installation {
    async fn new() -> Self {
        let (projects, admin, project, storage) = installation_over(keys()).await;
        Self {
            projects,
            admin,
            project,
            storage,
        }
    }

    /// A client created from `settings`: its identifier and secret, if any.
    async fn client(&self, name: &str, settings: ClientRoleSettings) -> (String, Option<String>) {
        let issued = self
            .projects
            .create_application(
                &self.admin,
                operation(self.storage.as_ref(), name).await,
                CreateApplicationRequest {
                    operated_by_organization: false,
                    pages: None,
                    project_id: self.project.clone(),
                    name: name.into(),
                    client: Some(settings),
                    resource: None,
                    org_id: None,
                },
            )
            .await
            .unwrap();
        (
            issued
                .response
                .application
                .unwrap()
                .client
                .unwrap()
                .client_id,
            issued.client_secret.map(|s| s.expose_secret().clone()),
        )
    }

    async fn rotate(
        &self,
        caller: &Caller,
        key: &str,
        client_id: &str,
    ) -> Result<Issued<CreateApplicationResponse>, ProjectError> {
        self.projects
            .rotate_client_secret(
                caller,
                operation(self.storage.as_ref(), key).await,
                RotateClientSecretRequest {
                    client_id: client_id.to_owned(),
                },
            )
            .await
    }

    async fn stored(&self, client_id: &str) -> OAuth2Client {
        self.storage
            .get_oauth2_client(client_id)
            .await
            .unwrap()
            .unwrap()
    }

    /// Whether `secret` authenticates the client now, as the token endpoint
    /// verifies it.
    async fn authenticates(&self, client_id: &str, secret: &str) -> bool {
        sid_authn::oauth2::OAuth2Server::client_secret_matches(
            &self.stored(client_id).await,
            &secret.into(),
        )
    }
}

fn secret_of(issued: &Issued<CreateApplicationResponse>) -> String {
    issued
        .client_secret
        .as_ref()
        .expect("a secret issued once")
        .expose_secret()
        .clone()
}

// A rotation answers a new secret that authenticates the same client, and
// the one before no longer does. Its retry, the answer having been lost,
// names the same client without a secret and rotates nothing; a new rotation
// then replaces the lost secret, and a late retry of the first still changes
// nothing. The recorded result holds no secret. Bug prevented: a leaked
// secret still accepted after its replacement, or a retry that invalidates
// the secret already handed out.
#[tokio::test]
async fn a_rotation_replaces_the_secret_once() {
    let i = Installation::new().await;
    let (client_id, first) = i
        .client("app", web_client(v1::IdTokenSigningAlgorithm::Unspecified))
        .await;
    let first = first.unwrap();
    assert!(i.authenticates(&client_id, &first).await);

    let rotated = i.rotate(&i.admin, "rotate", &client_id).await.unwrap();
    let second = secret_of(&rotated);
    assert!(rotated.response.client_secret.is_empty());
    assert!(!i.authenticates(&client_id, &first).await);
    assert!(i.authenticates(&client_id, &second).await);

    let retried = i.rotate(&i.admin, "rotate", &client_id).await.unwrap();
    assert!(retried.client_secret.is_none());
    assert_eq!(retried.response, rotated.response);
    assert!(i.authenticates(&client_id, &second).await);
    let recorded = i
        .storage
        .get_operation_result(
            &format!("profile:{}", i.admin.profile_id),
            &sid_core::models::OperationKey::parse("rotate").unwrap(),
        )
        .await
        .unwrap()
        .expect("the rotation recorded its completion");
    assert!(
        !recorded
            .completion
            .result
            .windows(second.len())
            .any(|w| w == second.as_bytes())
    );

    let third = secret_of(&i.rotate(&i.admin, "replace", &client_id).await.unwrap());
    assert!(!i.authenticates(&client_id, &second).await);
    let late = i.rotate(&i.admin, "rotate", &client_id).await.unwrap();
    assert!(late.client_secret.is_none());
    assert!(i.authenticates(&client_id, &third).await);
}

// Only a client that authenticates with a secret gets a new one, and only
// from an administrator: a public client, one that brought its own keys, an
// unknown one and an ordinary member's call are refused, and the clients
// stay as they were. Bug prevented: a public client given a secret, or a
// client's stronger credential shadowed by a new shared secret.
#[tokio::test]
async fn a_client_without_a_secret_gets_none() {
    let i = Installation::new().await;
    let alg = v1::IdTokenSigningAlgorithm::Unspecified;
    let jwks = serde_json::json!({ "keys": [{
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": "k1",
        // RFC 7515 Appendix A.3.1.
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    }]});
    let clients = [
        ClientRoleSettings {
            r#type: v1::ApplicationType::Spa as i32,
            ..web_client(alg)
        },
        ClientRoleSettings {
            jwks: Some(jwks.to_string()),
            ..web_client(alg)
        },
    ];
    for (n, settings) in clients.into_iter().enumerate() {
        let (client_id, secret) = i.client(&format!("app-{n}"), settings).await;
        assert!(secret.is_none());
        let before = i.stored(&client_id).await;
        let refused = i.rotate(&i.admin, &format!("rotate-{n}"), &client_id).await;
        assert!(
            matches!(&refused, Err(ProjectError::ClientHoldsNoSecret(id)) if *id == client_id),
            "{:?}",
            refused.err()
        );
        assert_eq!(i.stored(&client_id).await, before);
    }
    assert!(matches!(
        i.rotate(&i.admin, "rotate-unknown", "sid_unknown").await,
        Err(ProjectError::ClientNotFound(_))
    ));

    let (client_id, _) = i.client("confidential", web_client(alg)).await;
    let before = i.stored(&client_id).await;
    let outsider = member(stored_profile(i.storage.as_ref(), "member").await);
    assert!(matches!(
        i.rotate(&outsider, "rotate-member", &client_id).await,
        Err(ProjectError::Caller(_))
    ));
    assert_eq!(i.stored(&client_id).await, before);
}
