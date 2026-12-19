use core::ptr;

use rand::rngs::SysRng;

use super::*;
use crate::Group;
use crate::common::STR_HASH_TO_GROUP;

fn prf<CS: CipherSuite>(
    input: &[u8],
    key: <CS::Group as Group>::Scalar,
    info: &[u8],
    mode: Mode,
) -> Output<CS::Hash> {
    let t = compute_tweak::<CS>(key, Some(info)).unwrap();

    let dst = Dst::new::<CS>(&STR_HASH_TO_GROUP, mode);
    let point = CS::Group::hash_to_curve::<CS::Hash>(&[input], &dst.as_dst()).unwrap();

    // evaluatedElement = G.ScalarInverse(t) * blindedElement
    let res = point * &CS::Group::invert_scalar(t);

    finalize_after_unblind::<CS, _, _>(iter::once(res), iter::once(input), Some(info))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
}

fn verifiable_retrieval<CS: CipherSuite>() {
    let input = b"input";
    let info = b"info";
    let mut rng = SysRng;
    let server = PoprfServer::<CS>::new(&mut rng).unwrap();
    let client_blind_result = PoprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server_result = server
        .blind_evaluate(&mut rng, &client_blind_result.message, Some(info))
        .unwrap();
    let client_finalize_result = client_blind_result
        .state
        .finalize(
            input,
            &server_result.message,
            &server_result.proof,
            server.get_public_key(),
            Some(info),
        )
        .unwrap();
    let res2 = prf::<CS>(input, server.get_private_key(), info, Mode::Poprf);
    assert_eq!(client_finalize_result, res2);
}

fn verifiable_bad_public_key<CS: CipherSuite>() {
    let input = b"input";
    let info = b"info";
    let mut rng = SysRng;
    let server = PoprfServer::<CS>::new(&mut rng).unwrap();
    let client_blind_result = PoprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server_result = server
        .blind_evaluate(&mut rng, &client_blind_result.message, Some(info))
        .unwrap();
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
        Some(info),
    );
    assert!(client_finalize_result.is_err());
}

fn verifiable_server_evaluate<CS: CipherSuite>() {
    let input = b"input";
    let info = Some(b"info".as_slice());
    let mut rng = SysRng;
    let client_blind_result = PoprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server = PoprfServer::<CS>::new(&mut rng).unwrap();
    let server_result = server
        .blind_evaluate(&mut rng, &client_blind_result.message, info)
        .unwrap();

    let client_finalize = client_blind_result
        .state
        .finalize(
            input,
            &server_result.message,
            &server_result.proof,
            server.get_public_key(),
            info,
        )
        .unwrap();

    // We expect the outputs from client and server to be equal given an identical
    // input
    let server_evaluate = server.evaluate(input, info).unwrap();
    assert_eq!(client_finalize, server_evaluate);

    // We expect the outputs from client and server to be different given different
    // inputs
    let wrong_input = b"wrong input";
    let server_evaluate = server.evaluate(wrong_input, info).unwrap();
    assert!(client_finalize != server_evaluate);
}

fn zeroize_verifiable_client<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = PoprfClient::<CS>::blind(input, &mut rng).unwrap();

    let mut state = client_blind_result.state;
    unsafe { ptr::drop_in_place(&mut state) };
    assert!(state.serialize().iter().all(|&x| x == 0));

    let mut message = client_blind_result.message;
    unsafe { ptr::drop_in_place(&mut message) };
    assert!(message.serialize().iter().all(|&x| x == 0));
}

fn zeroize_verifiable_server<CS: CipherSuite>() {
    let input = b"input";
    let info = b"info";
    let mut rng = SysRng;
    let server = PoprfServer::<CS>::new(&mut rng).unwrap();
    let client_blind_result = PoprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server_result = server
        .blind_evaluate(&mut rng, &client_blind_result.message, Some(info))
        .unwrap();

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
        verifiable_bad_public_key::<Ristretto255>();
        verifiable_server_evaluate::<Ristretto255>();

        zeroize_verifiable_client::<Ristretto255>();
        zeroize_verifiable_server::<Ristretto255>();
    }

    verifiable_retrieval::<NistP256>();
    verifiable_bad_public_key::<NistP256>();
    verifiable_server_evaluate::<NistP256>();

    zeroize_verifiable_client::<NistP256>();
    zeroize_verifiable_server::<NistP256>();

    verifiable_retrieval::<NistP384>();
    verifiable_bad_public_key::<NistP384>();
    verifiable_server_evaluate::<NistP384>();

    zeroize_verifiable_client::<NistP384>();
    zeroize_verifiable_server::<NistP384>();

    verifiable_retrieval::<NistP521>();
    verifiable_bad_public_key::<NistP521>();
    verifiable_server_evaluate::<NistP521>();

    zeroize_verifiable_client::<NistP521>();
    zeroize_verifiable_server::<NistP521>();

    Ok(())
}
