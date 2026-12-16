// SPDX-License-Identifier: AGPL-3.0-only
//! Each caller refusal keeps the status the services have always answered
//! with. How a request's bearer reaches the verifier is tested end to end in
//! `tests/caller_verifier.rs`.

use tonic::Code;

use super::*;
use crate::grpc_error::extract_error_info;

// What is tested: the sign-in rules weigh the User-Agent a proxy forwarded
// before the one the proxy itself sent, and an empty value is none.
// Bug prevented: an authority reading the proxy's own agent, so every
// sign-in through it looks like one device to the new-device rule.
#[test]
fn the_forwarded_user_agent_comes_first() {
    let mut metadata = tonic::metadata::MetadataMap::new();
    metadata.insert("user-agent", "proxy/1".parse().unwrap());
    assert_eq!(user_agent(&metadata), Some("proxy/1"));
    metadata.insert("x-user-agent", "browser/2".parse().unwrap());
    assert_eq!(user_agent(&metadata), Some("browser/2"));
    metadata.insert("x-user-agent", "".parse().unwrap());
    assert_eq!(user_agent(&metadata), Some("proxy/1"));
    assert_eq!(captcha_pass(&metadata), None);
    metadata.insert("captcha-pass", "".parse().unwrap());
    assert_eq!(captcha_pass(&metadata), None);
    metadata.insert("captcha-pass", "pass".parse().unwrap());
    assert_eq!(captcha_pass(&metadata), Some("pass"));
}

#[test]
fn refusals_keep_their_status() {
    let unauthenticated = CallerError::Unauthenticated.into_status();
    assert_eq!(unauthenticated.code(), Code::Unauthenticated);
    assert_eq!(
        extract_error_info(&unauthenticated).unwrap().0,
        "TOKEN_INVALID"
    );
    let denied = CallerError::Denied.into_status();
    assert_eq!(denied.code(), Code::PermissionDenied);
    assert_eq!(
        extract_error_info(&denied).unwrap().0,
        "INSUFFICIENT_PERMISSIONS"
    );
    let unavailable = CallerError::Unavailable {
        what: "token revocation state",
        detail: "down".into(),
    }
    .into_status();
    assert_eq!(unavailable.code(), Code::Unavailable);
}
