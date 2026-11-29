// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn policy(mode: DpopMode, client_bound: bool) -> DpopPolicy {
    DpopPolicy {
        mode,
        proof_max_age: None,
        client_bound,
    }
}

/// A client that states nothing accepts a proof and requires none: it gets
/// Bearer without one and a bound token with one.
#[test]
fn the_default_accepts_a_proof_and_requires_none() {
    let default = DpopPolicy::default();
    assert_eq!(default.effective(), DpopMode::Accepted);
    assert!(!default.bound_access_tokens());
    assert_eq!(default.admits(false), Ok(()));
    assert_eq!(default.admits(true), Ok(()));
    assert_eq!(default.max_proof_age_seconds(), DPopProof::MAX_AGE_SECONDS);
}

/// Required refuses a request without a proof, whichever side requires it;
/// Off refuses a request with one, so a proof never turns into Bearer.
#[test]
fn required_needs_a_proof_and_off_takes_none() {
    for required in [
        policy(DpopMode::Required, false),
        policy(DpopMode::Accepted, true),
    ] {
        assert!(required.bound_access_tokens());
        assert_eq!(required.admits(false), Err(DpopRefusal::ProofRequired));
        assert_eq!(required.admits(true), Ok(()));
    }
    let off = policy(DpopMode::Off, false);
    assert!(!off.bound_access_tokens());
    assert_eq!(off.admits(true), Err(DpopRefusal::ProofNotAccepted));
    assert_eq!(off.admits(false), Ok(()));
}

/// What a client registers for itself never edits what its issuer set: the
/// issuer's mode and age limit stay through every declaration.
/// Bug prevented: a registration update resetting an issuer's Off or
/// Required, or its proof age limit.
#[test]
fn a_declaration_leaves_the_issuers_settings() {
    let limit = ProofMaxAge::try_from(10).unwrap();
    for mode in [DpopMode::Off, DpopMode::Accepted, DpopMode::Required] {
        let mut policy = DpopPolicy {
            mode,
            proof_max_age: Some(limit),
            client_bound: true,
        };
        policy.declare(false).unwrap();
        assert_eq!(policy.mode, mode);
        assert_eq!(policy.proof_max_age, Some(limit));
        assert!(!policy.client_bound);
    }
}

/// A client cannot declare itself bound while its issuer turned DPoP off,
/// and the refusal changes nothing.
#[test]
fn bound_is_refused_while_the_issuer_turned_dpop_off() {
    let mut off = policy(DpopMode::Off, false);
    assert_eq!(off.declare(true), Err(DeclaredWhileOff));
    assert_eq!(off, policy(DpopMode::Off, false));
}

/// A client that reads `true` because its issuer requires DPoP and writes
/// its registration back has not made a requirement of its own: once the
/// issuer relaxes the mode, the client is not bound for ever.
#[test]
fn the_issuers_requirement_read_back_is_not_the_clients() {
    let mut required = policy(DpopMode::Required, false);
    assert!(required.bound_access_tokens());
    required.declare(true).unwrap();
    assert!(!required.client_bound);
    required.mode = DpopMode::Accepted;
    assert!(!required.bound_access_tokens());

    // What the client itself declared earlier stays its own.
    let mut both = policy(DpopMode::Required, true);
    both.declare(true).unwrap();
    both.mode = DpopMode::Accepted;
    assert!(both.bound_access_tokens());
}

/// A proof age limit is one second up to the issuer's window, never beyond.
#[test]
fn the_age_limit_only_shortens_the_issuers_window() {
    assert_eq!(ProofMaxAge::try_from(0), Err(ProofMaxAgeOutOfRange));
    assert_eq!(
        ProofMaxAge::try_from(DPopProof::MAX_AGE_SECONDS + 1),
        Err(ProofMaxAgeOutOfRange)
    );
    let shortest = ProofMaxAge::try_from(1).unwrap();
    let longest = ProofMaxAge::try_from(DPopProof::MAX_AGE_SECONDS).unwrap();
    assert_eq!(shortest.seconds(), 1);
    assert_eq!(longest.seconds(), DPopProof::MAX_AGE_SECONDS);
    let limited = DpopPolicy {
        proof_max_age: Some(shortest),
        ..DpopPolicy::default()
    };
    assert_eq!(limited.max_proof_age_seconds(), 1);
}

/// A stored mode reads back as itself, and a stored limit out of range is
/// refused instead of widening the window.
#[test]
fn stored_values_read_back() {
    for mode in [DpopMode::Off, DpopMode::Accepted, DpopMode::Required] {
        assert_eq!(mode.as_str().parse::<DpopMode>(), Ok(mode));
    }
    assert!("bearer".parse::<DpopMode>().is_err());
    let stored = serde_json::json!({ "mode": "off", "proof_max_age": 30, "client_bound": false });
    let read: DpopPolicy = serde_json::from_value(stored).unwrap();
    assert_eq!(read.mode, DpopMode::Off);
    assert_eq!(read.max_proof_age_seconds(), 30);
    assert!(
        serde_json::from_value::<DpopPolicy>(serde_json::json!({ "proof_max_age": 600 })).is_err()
    );
    // A record written before the policy existed reads as the default.
    let absent: DpopPolicy = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(absent, DpopPolicy::default());
}
