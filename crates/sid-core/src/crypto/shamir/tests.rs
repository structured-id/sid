use super::*;

// ── GF(256) arithmetic tests ──

#[test]
fn gf256_add_is_xor() {
    assert_eq!(gf256_add(0, 0), 0);
    assert_eq!(gf256_add(0xFF, 0xFF), 0);
    assert_eq!(gf256_add(0xAB, 0x00), 0xAB);
    assert_eq!(gf256_add(0x53, 0xCA), 0x53 ^ 0xCA);
}

#[test]
fn gf256_mul_identity_and_zero() {
    assert_eq!(gf256_mul(0, 42), 0);
    assert_eq!(gf256_mul(42, 0), 0);
    assert_eq!(gf256_mul(1, 42), 42);
    assert_eq!(gf256_mul(42, 1), 42);
}

#[test]
fn gf256_mul_commutativity() {
    for a in [2u8, 3, 7, 100, 200, 255] {
        for b in [1u8, 2, 3, 50, 127, 254] {
            assert_eq!(gf256_mul(a, b), gf256_mul(b, a), "a={a}, b={b}");
        }
    }
}

#[test]
fn gf256_inverse_roundtrip() {
    for a in 1..=255u8 {
        let inv = gf256_inv(a);
        assert_eq!(gf256_mul(a, inv), 1, "a={a}, inv={inv}");
    }
}

#[test]
fn gf256_exp_table_generator_3() {
    // 3^0 = 1, 3^1 = 3
    assert_eq!(EXP_TABLE[0], 1);
    assert_eq!(EXP_TABLE[1], 3);
    // All 255 non-zero elements are generated (exp table covers all)
    let mut seen = [false; 256];
    for i in 0..255 {
        seen[EXP_TABLE[i] as usize] = true;
    }
    // 0 is never generated (it's the additive identity)
    assert!(!seen[0]);
    // All 1..=255 are generated
    for v in 1..=255u8 {
        assert!(seen[v as usize], "value {v} not generated");
    }
}

// ── Polynomial evaluation tests ──

#[test]
fn eval_constant_polynomial() {
    // f(x) = 42
    assert_eq!(gf256_eval_poly(&[42], 0), 42);
    assert_eq!(gf256_eval_poly(&[42], 1), 42);
    assert_eq!(gf256_eval_poly(&[42], 255), 42);
}

#[test]
fn eval_linear_polynomial_at_zero() {
    // f(x) = secret + a1*x, f(0) = secret
    assert_eq!(gf256_eval_poly(&[0xAB, 0x37], 0), 0xAB);
}

// ── Split/Reconstruct tests ──

#[test]
fn split_reconstruct_roundtrip_2_of_3() {
    let secret = b"this is a 32-byte secret key!!!";
    let shards = split(secret, 2, 3).unwrap();

    assert_eq!(shards.len(), 3);
    for shard in &shards {
        assert_eq!(shard.data().len(), secret.len());
    }

    // Any 2 of 3 reconstruct
    let recovered = reconstruct(&shards[0..2]).unwrap();
    assert_eq!(recovered, secret);

    let recovered = reconstruct(&shards[1..3]).unwrap();
    assert_eq!(recovered, secret);

    let recovered = reconstruct(&[shards[0].clone(), shards[2].clone()]).unwrap();
    assert_eq!(recovered, secret);

    // All 3 also reconstruct (over-determined)
    let recovered = reconstruct(&shards).unwrap();
    assert_eq!(recovered, secret);
}

#[test]
fn split_reconstruct_roundtrip_3_of_5() {
    let secret = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42];
    let shards = split(&secret, 3, 5).unwrap();
    assert_eq!(shards.len(), 5);

    // Any 3 of 5
    let recovered = reconstruct(&shards[0..3]).unwrap();
    assert_eq!(recovered, secret);

    let recovered = reconstruct(&shards[2..5]).unwrap();
    assert_eq!(recovered, secret);

    let recovered =
        reconstruct(&[shards[0].clone(), shards[2].clone(), shards[4].clone()]).unwrap();
    assert_eq!(recovered, secret);
}

#[test]
fn split_reconstruct_aes256_key() {
    // Real-world scenario: 32-byte AES-256 key
    let key: Vec<u8> = (0..32).collect();
    let shards = split(&key, 2, 3).unwrap();

    let recovered = reconstruct(&shards[0..2]).unwrap();
    assert_eq!(recovered, key);
}

#[test]
fn single_shard_reveals_nothing() {
    // Statistical test: single shard should look random
    let secret = vec![0u8; 32]; // all-zeros secret
    let shards = split(&secret, 2, 3).unwrap();

    // With a random polynomial, shards of an all-zero secret are NOT all-zero
    // (the random coefficient a1 makes f(x) = 0 + a1*x, so f(1)=a1, f(2)=2*a1, etc.)
    // At least one shard should be non-zero
    let any_nonzero = shards.iter().any(|s| s.data().iter().any(|&b| b != 0));
    assert!(any_nonzero, "shards of zero secret should not all be zero");
}

#[test]
fn wrong_threshold_fails_reconstruction() {
    let secret = b"secret data here";
    let shards = split(secret, 3, 5).unwrap();

    // Only 2 shards (threshold is 3) — reconstruction gives wrong result
    let recovered = reconstruct(&shards[0..2]).unwrap();
    // The reconstruction succeeds mathematically (Lagrange works on any 2 points)
    // but the result is WRONG because the polynomial has degree 2, not 1
    assert_ne!(recovered.as_slice(), secret.as_slice());
}

#[test]
fn threshold_equals_total() {
    let secret = b"all shards needed";
    let shards = split(secret, 3, 3).unwrap();

    // Need all 3
    let recovered = reconstruct(&shards).unwrap();
    assert_eq!(recovered, secret);

    // Only 2 gives wrong result
    let recovered = reconstruct(&shards[0..2]).unwrap();
    assert_ne!(recovered.as_slice(), secret.as_slice());
}

#[test]
fn shard_order_does_not_matter() {
    let secret = b"order independence test";
    let shards = split(secret, 2, 3).unwrap();

    let r1 = reconstruct(&[shards[0].clone(), shards[1].clone()]).unwrap();
    let r2 = reconstruct(&[shards[1].clone(), shards[0].clone()]).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(r1, secret);
}

#[test]
fn single_byte_secret() {
    let secret = vec![0x42];
    let shards = split(&secret, 2, 3).unwrap();
    let recovered = reconstruct(&shards[0..2]).unwrap();
    assert_eq!(recovered, secret);
}

#[test]
fn max_threshold_255_of_255() {
    let secret = vec![0xAB; 16];
    let shards = split(&secret, 255, 255).unwrap();
    assert_eq!(shards.len(), 255);

    let recovered = reconstruct(&shards).unwrap();
    assert_eq!(recovered, secret);
}

// ── Error handling tests ──

#[test]
fn split_threshold_too_low() {
    assert!(matches!(
        split(b"x", 1, 3),
        Err(ShamirError::ThresholdTooLow)
    ));
    assert!(matches!(
        split(b"x", 0, 3),
        Err(ShamirError::ThresholdTooLow)
    ));
}

#[test]
fn split_not_enough_shares() {
    assert!(matches!(
        split(b"x", 5, 3),
        Err(ShamirError::NotEnoughShares)
    ));
}

#[test]
fn split_empty_secret() {
    assert!(matches!(split(b"", 2, 3), Err(ShamirError::EmptySecret)));
}

#[test]
fn reconstruct_insufficient_shards() {
    let shards = split(b"test", 2, 3).unwrap();
    assert!(matches!(
        reconstruct(&shards[0..1]),
        Err(ShamirError::InsufficientShards { .. })
    ));
    assert!(matches!(
        reconstruct(&[]),
        Err(ShamirError::InsufficientShards { .. })
    ));
}

#[test]
fn reconstruct_duplicate_indices() {
    let shards = split(b"test", 2, 3).unwrap();
    let dup = vec![shards[0].clone(), shards[0].clone()];
    assert!(matches!(
        reconstruct(&dup),
        Err(ShamirError::DuplicateIndices)
    ));
}

#[test]
fn reconstruct_inconsistent_length() {
    let s1 = Shard::from_parts(1, vec![1, 2, 3]).unwrap();
    let s2 = Shard::from_parts(2, vec![4, 5]).unwrap();
    assert!(matches!(
        reconstruct(&[s1, s2]),
        Err(ShamirError::InconsistentShardLength)
    ));
}

#[test]
fn shard_from_parts_zero_index() {
    assert!(matches!(
        Shard::from_parts(0, vec![1]),
        Err(ShamirError::InvalidIndex)
    ));
}

#[test]
fn shard_into_parts_roundtrip() {
    let shard = Shard::from_parts(5, vec![10, 20, 30]).unwrap();
    let (idx, data) = shard.into_parts();
    assert_eq!(idx, 5);
    assert_eq!(data, vec![10, 20, 30]);
}

#[test]
fn shard_debug_does_not_leak_data() {
    let shard = Shard::from_parts(1, vec![0xDE, 0xAD]).unwrap();
    let debug = format!("{:?}", shard);
    assert!(debug.contains("data_len: 2"));
    assert!(!debug.contains("DE"));
    assert!(!debug.contains("AD"));
}

// ── Determinism tests ──

#[test]
fn different_splits_produce_different_shards() {
    let secret = b"determinism check";
    let s1 = split(secret, 2, 3).unwrap();
    let s2 = split(secret, 2, 3).unwrap();

    // Random coefficients mean shards differ (with overwhelming probability)
    let same = s1.iter().zip(s2.iter()).all(|(a, b)| a.data() == b.data());
    assert!(
        !same,
        "two independent splits should produce different shards"
    );

    // But both reconstruct to the same secret
    let r1 = reconstruct(&s1[0..2]).unwrap();
    let r2 = reconstruct(&s2[0..2]).unwrap();
    assert_eq!(r1, secret);
    assert_eq!(r2, secret);
}
