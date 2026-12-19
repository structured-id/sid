// SPDX-License-Identifier: AGPL-3.0-only

use std::time::{Duration, SystemTime};

use super::*;

fn attestation() -> FieldAttestation {
    FieldAttestation {
        source: FieldSource::Organization(Uuid::from_u128(0x0192f3a4_7c1e_7b2a_9d4e_3f5a6b7c8d90)),
        name: "email".into(),
        schema_version: "v1".into(),
        commitment: [0xa3; 32],
        method: "email_code".into(),
        assurance_level: "basic".into(),
        verified_at: 1_771_063_200,
        valid_until: None,
    }
}

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

/// What an issuer encodes reads back as itself, for the platform and an
/// organization alike, with and without an expiry. Bug prevented: a source
/// whose signed payload its recipient reads differently.
#[test]
fn an_attestation_reads_back_as_encoded() {
    let mut platform = attestation();
    platform.source = FieldSource::Platform;
    platform.valid_until = Some(1_800_000_000);
    for one in [attestation(), platform] {
        assert_eq!(FieldAttestation::read(&one.encode()), Ok(one));
    }
}

/// Only exactly the members, each in its exact form: a value or salt beside
/// them, a missing member, a duplicate name, an uppercase or short
/// commitment, a non-canonical organization, or a fractional time is
/// refused. Bug prevented: an attestation carrying the address it confirms,
/// or a payload whose meaning differs between readers.
#[test]
fn only_an_exact_payload_is_read() {
    let good: Value = serde_json::from_slice(&attestation().encode()).unwrap();
    let with = |name: &str, value: Value| {
        let mut document = good.clone();
        document[name] = value;
        serde_json::to_vec(&document).unwrap()
    };
    let without = |name: &str| {
        let mut document = good.clone();
        document.as_object_mut().unwrap().remove(name);
        serde_json::to_vec(&document).unwrap()
    };
    let refused = [
        with("value", Value::from("alice@sid.example.com")),
        with("salt", Value::from("0x00")),
        without("commitment"),
        with("commitment", Value::from(format!("0x{}", "A3".repeat(32)))),
        with("commitment", Value::from(format!("0x{}", "a3".repeat(31)))),
        with(
            "source",
            Value::from("0192F3A4-7C1E-7B2A-9D4E-3F5A6B7C8D90"),
        ),
        with("source", Value::from("acme")),
        with("verified_at", Value::from(1.5)),
        with("verified_at", Value::from(-1)),
        with("name", Value::from("")),
        br#"{"source":"platform","source":"platform"}"#.to_vec(),
    ];
    for payload in refused {
        assert!(
            FieldAttestation::read(&payload).is_err(),
            "{}",
            String::from_utf8_lossy(&payload)
        );
    }
}

/// An email confirmed by a code at basic assurance holds from its time
/// until its expiry; a future confirmation, an empty interval, an expired
/// one, another method or another field is refused. Bug prevented: a
/// recipient accepting a confirmation that did not happen yet or no longer
/// holds, or one made by a method it does not admit.
#[test]
fn an_attestation_holds_only_within_its_time_and_method() {
    let one = attestation();
    assert_eq!(one.holds_at(at(1_771_063_200)), Ok(()));
    assert_eq!(one.holds_at(at(1_771_063_199)), Err(AttestationError::Time));

    let mut expiring = attestation();
    expiring.valid_until = Some(1_771_063_300);
    assert_eq!(expiring.holds_at(at(1_771_063_299)), Ok(()));
    assert_eq!(
        expiring.holds_at(at(1_771_063_300)),
        Err(AttestationError::Time)
    );
    expiring.valid_until = Some(expiring.verified_at);
    assert_eq!(
        expiring.holds_at(at(1_771_063_200)),
        Err(AttestationError::Time)
    );

    let mut method = attestation();
    method.method = "basic".into();
    assert_eq!(
        method.holds_at(at(1_771_063_200)),
        Err(AttestationError::Method)
    );
    let mut field = attestation();
    field.name = "phone_number".into();
    assert_eq!(
        field.holds_at(at(1_771_063_200)),
        Err(AttestationError::Method)
    );
}
