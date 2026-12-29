// SPDX-License-Identifier: AGPL-3.0-only
//! The passkey prompt follows the policy sign-in follows: the mode a page is
//! shown is the mode the sign-in admits under, never a fixed default.

use crate::common;

use std::sync::Arc;

use common::mock_storage::MockStorage;
use common::{TestServices, issue_token, test_profile};
use sid_core::models::security_policy::PasskeyPromptMode;
use sid_core::models::{AuditEntry, Profile, ProfileType, SecurityPolicy};
use sid_proto::sid::v1::identity_service_server::IdentityService;
use sid_proto::sid::v1::{GetPasskeyPromptStateRequest, PasskeyPromptMode as WireMode};
use tonic::Request;

/// The CE policy with the passkey prompt in `mode`.
fn prompting(mode: PasskeyPromptMode) -> SecurityPolicy {
    let mut policy = SecurityPolicy::ce_default();
    policy.passkey_prompt.mode = mode;
    policy
}

/// The prompt mode `svc` reports to a signed-in profile.
async fn reported_mode(svc: &TestServices) -> WireMode {
    reported_mode_to(svc, test_profile()).await
}

/// The prompt mode `svc` reports to the signed-in `owner`.
async fn reported_mode_to(svc: &TestServices, owner: Profile) -> WireMode {
    svc.storage
        .create_profile(&owner, AuditEntry::system("test", "setup").into())
        .await
        .unwrap();
    let token = issue_token(&svc.jwt, &owner, &["openid".to_string()]);
    let mut req = Request::new(GetPasskeyPromptStateRequest {});
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let state = svc
        .identity
        .get_passkey_prompt_state(req)
        .await
        .unwrap()
        .into_inner()
        .state
        .unwrap();
    WireMode::try_from(state.mode).unwrap()
}

/// Bug prevented: the prompt read a fixed default while sign-in followed the
/// installation's policy, so a policy requiring a passkey before a full
/// session showed the prompt as optional and dismissible.
#[tokio::test]
async fn the_prompt_reports_the_installation_policy() {
    let svc = TestServices::with_security_policy(
        MockStorage::new(),
        prompting(PasskeyPromptMode::Required),
    );
    assert_eq!(reported_mode(&svc).await, WireMode::Required);
}

/// Bug prevented: a host keeping its own login policy required a passkey for
/// sign-in while the prompt still reported the installation default.
#[tokio::test]
async fn the_prompt_reports_the_host_requirement() {
    let host = Arc::new(sid_authn::login_policy::FixedLoginPolicy::of(&prompting(
        PasskeyPromptMode::Required,
    )));
    let svc = TestServices::with_login_policy(MockStorage::new(), host);
    assert_eq!(reported_mode(&svc).await, WireMode::Required);
}

/// A host that requires no passkey makes no prompt mandatory, whatever the
/// installation's own default would say.
#[tokio::test]
async fn a_host_requiring_no_passkey_makes_none_mandatory() {
    let host = Arc::new(sid_authn::login_policy::FixedLoginPolicy::of(&prompting(
        PasskeyPromptMode::None,
    )));
    let svc = TestServices::with_login_policy(MockStorage::new(), host);
    assert_ne!(reported_mode(&svc).await, WireMode::Required);
}

/// An identity another issuer vouches for signs in with that issuer's
/// credentials: it is prompted for no passkey here, whatever the policy.
/// Bug prevented: the record of an incoming identity asked to register, at
/// the recipient, a key its own issuer keeps.
#[tokio::test]
async fn a_received_identity_is_prompted_for_no_passkey() {
    for mode in [PasskeyPromptMode::Encouraged, PasskeyPromptMode::Required] {
        let svc = TestServices::with_security_policy(MockStorage::new(), prompting(mode));
        let mut received = test_profile();
        received.profile_type = ProfileType::Federated;
        assert_eq!(reported_mode_to(&svc, received).await, WireMode::None);
    }
}
