use std::iter;

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::Rng;

use super::*;

#[test]
fn pure_eddsa() {
    let mut message = [0; 1024];
    rand::rng().fill_bytes(&mut message);

    let mut sk = SecretKey::default();
    rand::rng().fill_bytes(&mut sk);
    let signing_key = SigningKey::from_bytes(&sk);

    let signature = signing_key.sign(&message);

    let custom_sk = Ed25519::deserialize_take_sk(&mut sk.as_slice()).unwrap();
    let custom_signature = sign(&custom_sk, false, iter::once(message.as_slice()));

    assert_eq!(
        signature.to_bytes(),
        custom_signature.serialize().as_slice()
    );

    let verifying_key = VerifyingKey::from(&signing_key);
    verifying_key.verify(&message, &signature).unwrap();

    let custom_pk = Ed25519::public_key(&custom_sk);
    verify(
        &custom_pk,
        false,
        iter::once(message.as_slice()),
        &custom_signature,
    )
    .unwrap();
}

#[test]
fn hash_eddsa() {
    let mut message = [0; 1024];
    rand::rng().fill_bytes(&mut message);
    let message = Sha512::new_with_prefix(message);
    let pre_hash = message.clone().finalize();

    let mut sk = SecretKey::default();
    rand::rng().fill_bytes(&mut sk);
    let signing_key = SigningKey::from_bytes(&sk);

    let signature = signing_key.sign_prehashed(message.clone(), None).unwrap();

    let custom_sk = Ed25519::deserialize_take_sk(&mut sk.as_slice()).unwrap();
    let custom_signature = sign(&custom_sk, true, iter::once(pre_hash.as_slice()));

    assert_eq!(
        signature.to_bytes(),
        custom_signature.serialize().as_slice()
    );

    let verifying_key = VerifyingKey::from(&signing_key);
    verifying_key
        .verify_prehashed(message, None, &signature)
        .unwrap();

    let custom_pk = Ed25519::public_key(&custom_sk);
    verify(
        &custom_pk,
        true,
        iter::once(pre_hash.as_slice()),
        &custom_signature,
    )
    .unwrap();
}

/// A signing key is written as its seed and read back as that seed:
/// most seeds are no canonical scalar, so reading one as a scalar failed
/// for about 15 keys in 16.
#[cfg(feature = "serde")]
#[test]
fn signing_key_serde_round_trip() {
    for _ in 0..64 {
        let mut seed = SecretKey::default();
        rand::rng().fill_bytes(&mut seed);
        let key = Ed25519::deserialize_take_sk(&mut seed.as_slice()).unwrap();

        let json = serde_json::to_string(&key).unwrap();
        assert_eq!(
            serde_json::from_str::<super::SigningKey>(&json).unwrap(),
            key
        );

        let binary = postcard::to_allocvec(&key).unwrap();
        assert_eq!(binary, seed, "the binary encoding is the seed");
        assert_eq!(
            postcard::from_bytes::<super::SigningKey>(&binary).unwrap(),
            key
        );
    }
}
