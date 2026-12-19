use core::ptr;

use ::alloc::vec;
use ::alloc::vec::Vec;
use rand::rngs::SysRng;

use super::*;
use crate::Group;
use crate::common::{Dst, STR_HASH_TO_GROUP};

fn prf<CS: CipherSuite>(
    input: &[u8],
    key: <CS::Group as Group>::Scalar,
    mode: Mode,
) -> Output<CS::Hash> {
    let dst = Dst::new::<CS>(&STR_HASH_TO_GROUP, mode);
    let point = CS::Group::hash_to_curve::<CS::Hash>(&[input], &dst.as_dst()).unwrap();

    let res = point * &key;

    finalize_after_unblind::<CS, _, _>(iter::once((input, res)))
        .next()
        .unwrap()
        .unwrap()
}

fn verifiable_retrieval<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = VoprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server = VoprfServer::<CS>::new(&mut rng).unwrap();
    let server_result = server.blind_evaluate(&mut rng, &client_blind_result.message);
    let client_finalize_result = client_blind_result
        .state
        .finalize(
            input,
            &server_result.message,
            &server_result.proof,
            server.get_public_key(),
        )
        .unwrap();
    let res2 = prf::<CS>(input, server.get_private_key(), Mode::Voprf);
    assert_eq!(client_finalize_result, res2);
}

fn verifiable_batch_retrieval<CS: CipherSuite>() {
    let mut rng = SysRng;
    let mut inputs = vec![];
    let mut client_states = vec![];
    let mut client_messages = vec![];
    let num_iterations = 10;
    for _ in 0..num_iterations {
        let mut input = [0u8; 32];
        rng.try_fill_bytes(&mut input).unwrap();
        let client_blind_result = VoprfClient::<CS>::blind(&input, &mut rng).unwrap();
        inputs.push(input);
        client_states.push(client_blind_result.state);
        client_messages.push(client_blind_result.message);
    }
    let server = VoprfServer::<CS>::new(&mut rng).unwrap();
    let prepared_evaluation_elements: Vec<_> = server
        .batch_blind_evaluate_prepare(client_messages.iter())
        .collect();
    let VoprfServerBatchEvaluateFinishResult { messages, proof } = server
        .batch_blind_evaluate_finish(
            &mut rng,
            client_messages.iter(),
            &prepared_evaluation_elements,
        )
        .unwrap();
    let messages: Vec<_> = messages.collect();
    let client_finalize_result = VoprfClient::batch_finalize(
        &inputs,
        &client_states,
        &messages,
        &proof,
        server.get_public_key(),
    )
    .unwrap()
    .collect::<Result<Vec<_>>>()
    .unwrap();
    let mut res2 = vec![];
    for input in inputs.iter().take(num_iterations) {
        let output = prf::<CS>(input, server.get_private_key(), Mode::Voprf);
        res2.push(output);
    }
    assert_eq!(client_finalize_result, res2);
}

fn verifiable_batch_bad_public_key<CS: CipherSuite>() {
    let mut rng = SysRng;
    let mut inputs = vec![];
    let mut client_states = vec![];
    let mut client_messages = vec![];
    let num_iterations = 10;
    for _ in 0..num_iterations {
        let mut input = [0u8; 32];
        rng.try_fill_bytes(&mut input).unwrap();
        let client_blind_result = VoprfClient::<CS>::blind(&input, &mut rng).unwrap();
        inputs.push(input);
        client_states.push(client_blind_result.state);
        client_messages.push(client_blind_result.message);
    }
    let server = VoprfServer::<CS>::new(&mut rng).unwrap();
    let prepared_evaluation_elements: Vec<_> = server
        .batch_blind_evaluate_prepare(client_messages.iter())
        .collect();
    let VoprfServerBatchEvaluateFinishResult { messages, proof } = server
        .batch_blind_evaluate_finish(
            &mut rng,
            client_messages.iter(),
            &prepared_evaluation_elements,
        )
        .unwrap();
    let messages: Vec<_> = messages.collect();
    let wrong_pk = {
        let dst = Dst::new::<CS>(&STR_HASH_TO_GROUP, Mode::Oprf);
        // Choose a group element that is unlikely to be the right public key
        CS::Group::hash_to_curve::<CS::Hash>(&[b"msg"], &dst.as_dst()).unwrap()
    };
    let client_finalize_result =
        VoprfClient::batch_finalize(&inputs, &client_states, &messages, &proof, wrong_pk);
    assert!(client_finalize_result.is_err());
}

fn verifiable_bad_public_key<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = VoprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server = VoprfServer::<CS>::new(&mut rng).unwrap();
    let server_result = server.blind_evaluate(&mut rng, &client_blind_result.message);
    let wrong_pk = {
        let dst = Dst::new::<CS>(&STR_HASH_TO_GROUP, Mode::Oprf);
        // Choose a group element that is unlikely to be the right public key
        CS::Group::hash_to_curve::<CS::Hash>(&[b"msg"], &dst.as_dst()).unwrap()
    };
    let client_finalize_result = client_blind_result.state.finalize(
        input,
        &server_result.message,
        &server_result.proof,
        wrong_pk,
    );
    assert!(client_finalize_result.is_err());
}

fn verifiable_server_evaluate<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = VoprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server = VoprfServer::<CS>::new(&mut rng).unwrap();
    let server_result = server.blind_evaluate(&mut rng, &client_blind_result.message);

    let client_finalize = client_blind_result
        .state
        .finalize(
            input,
            &server_result.message,
            &server_result.proof,
            server.get_public_key(),
        )
        .unwrap();

    // We expect the outputs from client and server to be equal given an identical
    // input
    let server_evaluate = server.evaluate(input).unwrap();
    assert_eq!(client_finalize, server_evaluate);

    // We expect the outputs from client and server to be different given different
    // inputs
    let wrong_input = b"wrong input";
    let server_evaluate = server.evaluate(wrong_input).unwrap();
    assert!(client_finalize != server_evaluate);
}

fn zeroize_voprf_client<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = VoprfClient::<CS>::blind(input, &mut rng).unwrap();

    let mut state = client_blind_result.state;
    unsafe { ptr::drop_in_place(&mut state) };
    assert!(state.serialize().iter().all(|&x| x == 0));

    let mut message = client_blind_result.message;
    unsafe { ptr::drop_in_place(&mut message) };
    assert!(message.serialize().iter().all(|&x| x == 0));
}

fn zeroize_voprf_server<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = VoprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server = VoprfServer::<CS>::new(&mut rng).unwrap();
    let server_result = server.blind_evaluate(&mut rng, &client_blind_result.message);

    let mut state = server;
    unsafe { ptr::drop_in_place(&mut state) };
    assert!(state.serialize().iter().all(|&x| x == 0));

    let mut message = server_result.message;
    unsafe { ptr::drop_in_place(&mut message) };
    assert!(message.serialize().iter().all(|&x| x == 0));

    let mut proof = server_result.proof;
    unsafe { ptr::drop_in_place(&mut proof) };
    assert!(proof.serialize().iter().all(|&x| x == 0));
}

#[test]
fn test_functionality() -> Result<()> {
    use p256::NistP256;
    use p384::NistP384;
    use p521::NistP521;

    #[cfg(feature = "ristretto255")]
    {
        use crate::Ristretto255;

        verifiable_retrieval::<Ristretto255>();
        verifiable_batch_retrieval::<Ristretto255>();
        verifiable_bad_public_key::<Ristretto255>();
        verifiable_batch_bad_public_key::<Ristretto255>();
        verifiable_server_evaluate::<Ristretto255>();

        zeroize_voprf_client::<Ristretto255>();
        zeroize_voprf_server::<Ristretto255>();
    }

    verifiable_retrieval::<NistP256>();
    verifiable_batch_retrieval::<NistP256>();
    verifiable_bad_public_key::<NistP256>();
    verifiable_batch_bad_public_key::<NistP256>();
    verifiable_server_evaluate::<NistP256>();

    zeroize_voprf_client::<NistP256>();
    zeroize_voprf_server::<NistP256>();

    verifiable_retrieval::<NistP384>();
    verifiable_batch_retrieval::<NistP384>();
    verifiable_bad_public_key::<NistP384>();
    verifiable_batch_bad_public_key::<NistP384>();
    verifiable_server_evaluate::<NistP384>();

    zeroize_voprf_client::<NistP384>();
    zeroize_voprf_server::<NistP384>();

    verifiable_retrieval::<NistP521>();
    verifiable_batch_retrieval::<NistP521>();
    verifiable_bad_public_key::<NistP521>();
    verifiable_batch_bad_public_key::<NistP521>();
    verifiable_server_evaluate::<NistP521>();

    zeroize_voprf_client::<NistP521>();
    zeroize_voprf_server::<NistP521>();

    Ok(())
}
