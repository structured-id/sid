// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

/// An exchange is exactly its 16 bytes: a shorter or longer reference names
/// no exchange, so a truncated retry cannot match another one.
#[test]
fn exchange_is_sixteen_bytes() {
    let bytes = [7u8; NATIVE_EXCHANGE_LEN];
    assert_eq!(
        NativeExchange::from_bytes(&bytes).unwrap().as_bytes(),
        &bytes
    );
    assert!(NativeExchange::from_bytes(&bytes[..15]).is_none());
    assert!(NativeExchange::from_bytes(&[7u8; 17]).is_none());
    assert!(NativeExchange::from_bytes(&[]).is_none());
}

fn exchange(byte: u8) -> NativeExchange {
    NativeExchange::from_bytes(&[byte; NATIVE_EXCHANGE_LEN]).unwrap()
}

/// A generation rotated by `by` whose redelivery lasts until `until`.
fn rotated(by: NativeExchange, until: Timestamp, sealed: Option<&[u8]>) -> NativeGenerationState {
    NativeGenerationState::Rotated {
        exchange: by,
        successor: Uuid::now_v7(),
        redeliver_until: until,
        sealed: sealed.map(<[u8]>::to_vec),
    }
}

/// One decision for every store: a current generation commits its
/// successor; only the rotating exchange's retry inside its window, with the
/// successor unused, gets the sealed result again; a different exchange, a
/// passed window and a used successor each find the credential retired.
#[test]
fn rotation_is_decided_by_the_generation_alone() {
    let now = Timestamp::now();
    let later = now + jiff::SignedDuration::from_secs(30);
    let earlier = now - jiff::SignedDuration::from_secs(1);
    let x = exchange(1);

    assert_eq!(
        NativeGenerationState::Current.rotation_by(x, now),
        NativeRotationDecision::CommitSuccessor
    );
    assert_eq!(
        rotated(x, later, Some(b"sealed")).rotation_by(x, now),
        NativeRotationDecision::Answer(NativeRotationOutcome::Redeliver(b"sealed".to_vec()))
    );
    let retired = NativeRotationDecision::Answer(NativeRotationOutcome::Retired);
    assert_eq!(
        rotated(x, later, Some(b"sealed")).rotation_by(exchange(2), now),
        retired,
        "another exchange"
    );
    assert_eq!(
        rotated(x, earlier, Some(b"sealed")).rotation_by(x, now),
        retired,
        "a passed window"
    );
    assert_eq!(
        rotated(x, now, Some(b"sealed")).rotation_by(x, now),
        retired,
        "the window's own end"
    );
    assert_eq!(
        rotated(x, later, None).rotation_by(x, now),
        retired,
        "a used successor"
    );
}
