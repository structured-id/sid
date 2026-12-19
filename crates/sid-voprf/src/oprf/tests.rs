use core::ptr;

use rand::TryRng;
use rand::rngs::SysRng;

use super::*;
use crate::Group;
use crate::common::{Dst, STR_HASH_TO_GROUP};

fn prf<CS: CipherSuite>(
    input: &[u8],
    key: <CS::Group as Group>::Scalar,
    info: &[u8],
    mode: Mode,
) -> Output<CS::Hash> {
    let dst = Dst::new::<CS>(&STR_HASH_TO_GROUP, mode);
    let point = CS::Group::hash_to_curve::<CS::Hash>(&[input], &dst.as_dst()).unwrap();

    let res = point * &key;

    finalize_after_unblind::<CS, _, _>(iter::once((input, res)), info)
        .next()
        .unwrap()
        .unwrap()
}

fn base_retrieval<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = OprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server = OprfServer::<CS>::new(&mut rng).unwrap();
    let message = server.blind_evaluate(&client_blind_result.message);
    let client_finalize_result = client_blind_result.state.finalize(input, &message).unwrap();
    let res2 = prf::<CS>(input, server.get_private_key(), &[], Mode::Oprf);
    assert_eq!(client_finalize_result, res2);
}

fn base_inversion_unsalted<CS: CipherSuite>() {
    let mut rng = SysRng;
    let mut input = [0u8; 64];
    rng.try_fill_bytes(&mut input).unwrap();
    let client_blind_result = OprfClient::<CS>::blind(&input, &mut rng).unwrap();
    let client_finalize_result = client_blind_result
        .state
        .finalize(&input, &EvaluationElement(client_blind_result.message.0))
        .unwrap();

    let dst = Dst::new::<CS>(&STR_HASH_TO_GROUP, Mode::Oprf);
    let point = CS::Group::hash_to_curve::<CS::Hash>(&[&input], &dst.as_dst()).unwrap();
    let res2 = finalize_after_unblind::<CS, _, _>(iter::once((input.as_ref(), point)), &[])
        .next()
        .unwrap()
        .unwrap();

    assert_eq!(client_finalize_result, res2);
}

fn server_evaluate<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = OprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server = OprfServer::<CS>::new(&mut rng).unwrap();
    let server_result = server.blind_evaluate(&client_blind_result.message);

    let client_finalize = client_blind_result
        .state
        .finalize(input, &server_result)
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

fn zeroize_oprf_client<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = OprfClient::<CS>::blind(input, &mut rng).unwrap();

    let mut state = client_blind_result.state;
    unsafe { ptr::drop_in_place(&mut state) };
    assert!(state.serialize().iter().all(|&x| x == 0));

    let mut message = client_blind_result.message;
    unsafe { ptr::drop_in_place(&mut message) };
    assert!(message.serialize().iter().all(|&x| x == 0));
}

fn zeroize_oprf_server<CS: CipherSuite>() {
    let input = b"input";
    let mut rng = SysRng;
    let client_blind_result = OprfClient::<CS>::blind(input, &mut rng).unwrap();
    let server = OprfServer::<CS>::new(&mut rng).unwrap();
    let mut message = server.blind_evaluate(&client_blind_result.message);

    let mut state = server;
    unsafe { ptr::drop_in_place(&mut state) };
    assert!(state.serialize().iter().all(|&x| x == 0));

    unsafe { ptr::drop_in_place(&mut message) };
    assert!(message.serialize().iter().all(|&x| x == 0));
}

#[test]
fn test_functionality() -> Result<()> {
    use p256::NistP256;
    use p384::NistP384;
    use p521::NistP521;

    #[cfg(feature = "ristretto255")]
    {
        use crate::Ristretto255;

        base_retrieval::<Ristretto255>();
        base_inversion_unsalted::<Ristretto255>();
        server_evaluate::<Ristretto255>();

        zeroize_oprf_client::<Ristretto255>();
        zeroize_oprf_server::<Ristretto255>();
    }

    base_retrieval::<NistP256>();
    base_inversion_unsalted::<NistP256>();
    server_evaluate::<NistP256>();

    zeroize_oprf_client::<NistP256>();
    zeroize_oprf_server::<NistP256>();

    base_retrieval::<NistP384>();
    base_inversion_unsalted::<NistP384>();
    server_evaluate::<NistP384>();

    zeroize_oprf_client::<NistP384>();
    zeroize_oprf_server::<NistP384>();

    base_retrieval::<NistP521>();
    base_inversion_unsalted::<NistP521>();
    server_evaluate::<NistP521>();

    zeroize_oprf_client::<NistP521>();
    zeroize_oprf_server::<NistP521>();

    Ok(())
}
