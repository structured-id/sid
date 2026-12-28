// SPDX-License-Identifier: AGPL-3.0-only
//! Signing keys administered by a managing service: a machine user
//! authenticates with its own token for the issuer's signing-key API and
//! holds the read or change action on that resource by a role assignment.
//! It reaches that issuer's keys only; the administrator's session stays
//! admitted beside it.

use crate::common;

use std::sync::Arc;

use common::TestServices;
use common::mock_storage::MockStorage;
use sid_core::models::machine_user::{MachineCredentialType, MachineOwner, MachineUserCredential};
use sid_core::models::{
    AuditEntry, MachineUser, ProjectId, ProtectedResource, ResourceAccess, ResourceId, Role,
    RoleAssignment, RoleAssignmentPrincipal, SIGNING_KEY_ACTIONS, SIGNING_KEY_CHANGE,
    SIGNING_KEY_READ,
};
use sid_proto::sid::v1::admin::key_service_server::KeyService;
use sid_proto::sid::v1::admin::{self as pb};
use sid_server::grpc::key_service::{KeyServiceImpl, KeyServices};
use tonic::{Code, Request};

const SERVICE: &str = "mu_key_administrator";
const SERVICE_SECRET: &str = "key-administrator-secret";

/// An installation with its signing-key API resource, a machine user that
/// may obtain tokens for it and for the authorization API, and the key
/// service admitting services as a server start configures it.
struct Keys {
    svc: TestServices,
    keys: KeyServiceImpl,
    machine: MachineUser,
    resource: ProtectedResource,
}

async fn keys() -> Keys {
    let machine = MachineUser::new(
        ProjectId::SYSTEM,
        SERVICE,
        "Managing service",
        MachineOwner::System,
    );
    let svc = TestServices::new(
        MockStorage::new()
            .with_machine_user(machine.clone())
            .with_machine_credential(MachineUserCredential::new(
                machine.id,
                "kid_key_administrator",
                MachineCredentialType::ClientSecret,
                sid_authn::bearer_secret::verifier_of(SERVICE_SECRET),
            )),
    );
    let resource =
        sid_authn::issuer::ensure_signing_key_api_resource(svc.storage.as_ref(), &svc.issuer)
            .await
            .unwrap();
    let authorization_api =
        sid_authn::issuer::ensure_authorization_api_resource(svc.storage.as_ref(), &svc.issuer)
            .await
            .unwrap();
    for (api, scopes) in [
        (&resource, SIGNING_KEY_ACTIONS.map(String::from).to_vec()),
        (
            &authorization_api,
            vec![sid_core::models::AUTHZ_CHECK.to_string()],
        ),
    ] {
        svc.storage
            .set_resource_access(
                &ResourceAccess {
                    client_id: SERVICE.into(),
                    resource_id: api.id,
                    scopes,
                    created_at: jiff::Timestamp::now(),
                },
                AuditEntry::system("test", "access").into(),
            )
            .await
            .unwrap();
    }
    let tokens = Arc::new(
        sid_authn::resource_token::ResourceTokenVerifier::new(
            svc.issuers.clone(),
            svc.issuer.clone(),
            resource.indicator.clone(),
        )
        .await
        .unwrap(),
    );
    let keys = KeyServiceImpl::new(
        svc.storage.clone(),
        svc.issuers.clone(),
        svc.jwt.shared_verifier(),
        svc.revocation_cache.clone(),
    )
    .with_key_services(KeyServices {
        engine: Arc::new(sid_authz::CeAuthzEngine::new(svc.storage.clone())),
        tokens,
        resource: resource.id,
        issuer: svc.issuer.id,
    });
    Keys {
        svc,
        keys,
        machine,
        resource,
    }
}

impl Keys {
    /// Assign the machine user a role holding `actions` on `resource`.
    async fn grant(&self, actions: &[&str], resource: ResourceId) {
        let name = format!("keys-{}", uuid::Uuid::now_v7().simple());
        let mut role = Role::new(ProjectId::SYSTEM, &name, &name);
        role.permissions = actions.iter().map(|a| a.to_string()).collect();
        self.svc
            .storage
            .create_role(&role, AuditEntry::system("test", "role").into())
            .await
            .unwrap();
        let assignment = RoleAssignment::new(
            RoleAssignmentPrincipal::MachineUser(self.machine.id),
            role.id,
        )
        .on_resource(resource);
        self.svc
            .storage
            .create_role_assignment(&assignment, AuditEntry::system("test", "grant").into())
            .await
            .unwrap();
    }

    /// The machine user's own token for the API at `endpoint`, asking for
    /// `scope` only when given.
    async fn token(&self, endpoint: String, scope: Option<&str>) -> String {
        use sid_proto::sid::v1::OAuth2TokenRequest;
        use sid_proto::sid::v1::auth_service_server::AuthService;
        self.svc
            .auth
            .o_auth2_token(Request::new(OAuth2TokenRequest {
                grant_type: "client_credentials".into(),
                client_id: Some(SERVICE.into()),
                client_secret: Some(SERVICE_SECRET.into()),
                issuer_handle: self.svc.issuer.handle.to_string(),
                resource: vec![endpoint],
                scope: scope.map(str::to_string),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner()
            .access_token
    }

    async fn key_token(&self) -> String {
        self.token(
            sid_authn::issuer::signing_key_api_endpoint(&self.svc.issuer.canonical_url),
            None,
        )
        .await
    }

    fn handle(&self) -> String {
        self.svc.issuer.handle.to_string()
    }

    async fn key_count(&self) -> usize {
        self.svc.issuers.keys(&self.svc.issuer).await.unwrap().len()
    }
}

/// `message` as `token`'s command keyed by `key`.
fn bearing<T>(token: &str, key: &str, message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    common::name_command(request.metadata_mut(), key);
    request
}

/// A service holding both actions on the signing-key API lists the keys,
/// creates a Standby key, gets the same key back for a retried creation,
/// reads its public half, and is told when it may activate it.
/// Bug prevented: an administrative executor unable to rotate an issuer it
/// administers, or a retried creation leaving a second key.
#[tokio::test]
async fn a_service_holding_the_actions_rotates_its_issuer() {
    let k = keys().await;
    k.grant(&SIGNING_KEY_ACTIONS, k.resource.id).await;
    let token = k.key_token().await;

    let listed = k
        .keys
        .list_keys(bearing(
            &token,
            "b10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01",
            pb::ListKeysRequest {
                issuer_handle: k.handle(),
            },
        ))
        .await
        .unwrap()
        .into_inner()
        .keys;
    // The issuer's first keys: EdDSA and RS256.
    assert_eq!(listed.len(), 2);

    let create = pb::CreateKeyRequest {
        issuer_handle: k.handle(),
        algorithm: "EdDSA".into(),
    };
    let key = "b10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02";
    let created = k
        .keys
        .create_key(bearing(&token, key, create.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(created.status, pb::KeyStatus::Standby as i32);
    let retried = k
        .keys
        .create_key(bearing(&token, key, create))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(retried, created);
    assert_eq!(k.key_count().await, 3);

    let public = k
        .keys
        .get_public_key(bearing(
            &token,
            "b10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a03",
            pb::GetPublicKeyRequest {
                issuer_handle: k.handle(),
                kid: created.kid.clone(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(public.kid, created.kid);

    let early = k
        .keys
        .activate_key(bearing(
            &token,
            "b10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a04",
            pb::ActivateKeyRequest {
                issuer_handle: k.handle(),
                kid: created.kid,
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(early.code(), Code::FailedPrecondition, "{early:?}");
}

/// A service reads with the read action alone but changes nothing with it;
/// without any role on the signing-key API, with the role on another
/// resource, or with a token that does not carry the change scope, a change
/// is refused and no key is created.
/// Bug prevented: a read grant or any token for the API rotating keys.
#[tokio::test]
async fn a_service_without_the_change_action_changes_nothing() {
    let k = keys().await;
    let token = k.key_token().await;
    let create = |key: &str| {
        bearing(
            &token,
            key,
            pb::CreateKeyRequest {
                issuer_handle: k.handle(),
                algorithm: "EdDSA".into(),
            },
        )
    };
    let refused = k
        .keys
        .create_key(create("c10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01"))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");

    // The change action on another resource grants nothing here.
    let elsewhere =
        sid_authn::issuer::ensure_authorization_api_resource(k.svc.storage.as_ref(), &k.svc.issuer)
            .await
            .unwrap();
    k.grant(&[SIGNING_KEY_CHANGE], elsewhere.id).await;
    let refused = k
        .keys
        .create_key(create("c10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02"))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");

    // Reading alone.
    k.grant(&[SIGNING_KEY_READ], k.resource.id).await;
    k.keys
        .list_keys(bearing(
            &token,
            "c10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a03",
            pb::ListKeysRequest {
                issuer_handle: k.handle(),
            },
        ))
        .await
        .unwrap();
    let refused = k
        .keys
        .create_key(create("c10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a04"))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");

    // Both actions granted, but a token asked for reading only.
    k.grant(&[SIGNING_KEY_CHANGE], k.resource.id).await;
    let read_only = k
        .token(
            sid_authn::issuer::signing_key_api_endpoint(&k.svc.issuer.canonical_url),
            Some(SIGNING_KEY_READ),
        )
        .await;
    let refused = k
        .keys
        .create_key(bearing(
            &read_only,
            "c10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a05",
            pb::CreateKeyRequest {
                issuer_handle: k.handle(),
                algorithm: "EdDSA".into(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    assert_eq!(k.key_count().await, 2);
}

/// The service's token for another API is not a token for this one, and no
/// administrator session either: refused as unauthenticated, nothing
/// created.
/// Bug prevented: any machine token of the installation administering keys.
#[tokio::test]
async fn a_token_for_another_api_is_not_admitted() {
    let k = keys().await;
    k.grant(&SIGNING_KEY_ACTIONS, k.resource.id).await;
    let other = k
        .token(
            sid_authn::issuer::authorization_api_endpoint(&k.svc.issuer.canonical_url),
            None,
        )
        .await;
    let refused = k
        .keys
        .create_key(bearing(
            &other,
            "d10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01",
            pb::CreateKeyRequest {
                issuer_handle: k.handle(),
                algorithm: "EdDSA".into(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    assert_eq!(k.key_count().await, 2);
}

/// Admitted on one issuer's signing-key API, the service finds no other
/// issuer of the installation: listing, creating there or activating that
/// issuer's key are not found, and its key set stays as it was.
/// Bug prevented: a rotation reaching a sibling issuer.
#[tokio::test]
async fn a_service_does_not_reach_a_sibling_issuer() {
    let k = keys().await;
    k.grant(&SIGNING_KEY_ACTIONS, k.resource.id).await;
    let token = k.key_token().await;
    let sibling = sid_authn::issuer::ensure_local_issuer(
        k.svc.storage.as_ref(),
        common::test_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        sid_core::models::OrgId::generate(),
    )
    .await
    .unwrap();
    let sibling_kid = k.svc.issuers.keys(&sibling).await.unwrap()[0]
        .key_id
        .clone();
    let handle = sibling.handle.to_string();

    let listed = k
        .keys
        .list_keys(bearing(
            &token,
            "e10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a01",
            pb::ListKeysRequest {
                issuer_handle: handle.clone(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(listed.code(), Code::NotFound, "{listed:?}");
    let created = k
        .keys
        .create_key(bearing(
            &token,
            "e10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a02",
            pb::CreateKeyRequest {
                issuer_handle: handle.clone(),
                algorithm: "EdDSA".into(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(created.code(), Code::NotFound, "{created:?}");
    let activated = k
        .keys
        .activate_key(bearing(
            &token,
            "e10c2c5e-0f0b-4a55-9d54-6d2d3a0c1a03",
            pb::ActivateKeyRequest {
                issuer_handle: handle,
                kid: sibling_kid.clone(),
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(activated.code(), Code::NotFound, "{activated:?}");

    let sibling_keys = k.svc.issuers.keys(&sibling).await.unwrap();
    assert_eq!(sibling_keys.len(), 2);
    assert_eq!(sibling_keys[0].key_id, sibling_kid);
}
