use hkdf::Hkdf;
use rand::rngs::SysRng;
use rand_core::{Rng, UnwrapErr};

use super::*;
use crate::ciphersuite::{KeGroup, OprfHash};
use crate::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientLoginFinishResult,
    ClientLoginStartResult, ClientRegistration, ClientRegistrationFinishParameters,
    ClientRegistrationFinishResult, ClientRegistrationStartResult, ServerLogin,
    ServerLoginParameters, ServerLoginStartResult, ServerRegistration,
    ServerRegistrationStartResult, ServerSetup,
};

macro_rules! test {
    ($mod:ident, $point:ty) => {
        mod $mod {

            use proptest::prelude::*;

            use super::*;

            proptest! {
                #[test]
                fn pub_from_priv(kp in KeyPair::<$point>::uniform_keypair_strategy()) {
                    let pk = kp.public();
                    let sk = kp.private();
                    prop_assert_eq!(&sk.public_key(), pk);
                }

                #[test]
                fn dh(kp1 in KeyPair::<$point>::uniform_keypair_strategy(),
                                  kp2 in KeyPair::<$point>::uniform_keypair_strategy()) {

                    let dh1 = kp2.private().ke_diffie_hellman(&kp1.public());
                    let dh2 = kp1.private().ke_diffie_hellman(kp2.public());

                    prop_assert_eq!(dh1, dh2);
                }

                #[test]
                fn private_key_slice(kp in KeyPair::<$point>::uniform_keypair_strategy()) {
                    let sk_bytes = kp.private().serialize().to_vec();

                    let kp2 = PrivateKey::<$point>::deserialize_take_key_pair(&mut (sk_bytes.as_slice()))?;
                    let kp2_private_bytes = kp2.private().serialize().to_vec();

                    prop_assert_eq!(sk_bytes, kp2_private_bytes);
                }
            }
        }
    };
}

#[cfg(feature = "ristretto255")]
test!(ristretto, crate::Ristretto255);
test!(p256, ::p256::NistP256);
test!(p384, ::p384::NistP384);
test!(p521, ::p521::NistP521);

struct Default;

impl CipherSuite for Default {
    #[cfg(feature = "ristretto255")]
    type OprfCs = crate::Ristretto255;
    #[cfg(not(feature = "ristretto255"))]
    type OprfCs = ::p256::NistP256;
    #[cfg(feature = "ristretto255")]
    type KeyExchange = crate::TripleDh<crate::Ristretto255, sha2::Sha512>;
    #[cfg(not(feature = "ristretto255"))]
    type KeyExchange = crate::TripleDh<::p256::NistP256, sha2::Sha256>;
    type Ksf = crate::ksf::Identity;
}

#[derive(Clone)]
struct RemoteSeed<H: OutputSizeUser>(Output<H>);

#[derive(Clone)]
struct RemoteKey(PrivateKey<KeGroup<Default>>);

const PASSWORD: &str = "password";

#[test]
fn remote_key() {
    let sk = PrivateKey(KeGroup::<Default>::random_sk(&mut UnwrapErr(SysRng)));
    let pk = sk.public_key();
    let sk = RemoteKey(sk);
    let keypair = KeyPair::new(sk, pk);

    let server_setup =
        ServerSetup::<Default, RemoteKey>::new_with_key_pair(&mut UnwrapErr(SysRng), keypair);

    let ClientRegistrationStartResult {
        message,
        state: client,
    } = ClientRegistration::<Default>::start(&mut UnwrapErr(SysRng), PASSWORD.as_bytes()).unwrap();
    let ServerRegistrationStartResult { message, .. } =
        ServerRegistration::start(&server_setup, message, &[]).unwrap();
    let ClientRegistrationFinishResult { message, .. } = client
        .finish(
            &mut UnwrapErr(SysRng),
            PASSWORD.as_bytes(),
            message,
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let file = ServerRegistration::finish(message);

    let ClientLoginStartResult {
        message,
        state: client,
    } = ClientLogin::<Default>::start(&mut UnwrapErr(SysRng), PASSWORD.as_bytes()).unwrap();
    let builder = ServerLogin::builder(
        &mut UnwrapErr(SysRng),
        &server_setup,
        Some(file),
        message,
        &[],
        ServerLoginParameters::default(),
    )
    .unwrap();
    let shared_secret = builder.private_key().0.ke_diffie_hellman(builder.data());
    let ServerLoginStartResult {
        message,
        state: server,
        ..
    } = builder.build(shared_secret).unwrap();
    let ClientLoginFinishResult { message, .. } = client
        .finish(
            &mut UnwrapErr(SysRng),
            PASSWORD.as_bytes(),
            message,
            ClientLoginFinishParameters::default(),
        )
        .unwrap();
    server
        .finish(message, ServerLoginParameters::default())
        .unwrap();
}

#[test]
fn remote_seed() {
    let mut oprf_seed = RemoteSeed::<OprfHash<Default>>(Array::default());
    UnwrapErr(SysRng).fill_bytes(&mut oprf_seed.0);

    let sk = PrivateKey(KeGroup::<Default>::random_sk(&mut UnwrapErr(SysRng)));
    let pk = sk.public_key();
    let sk = RemoteKey(sk);
    let keypair = KeyPair::new(sk, pk);

    let server_setup = ServerSetup::<Default, _, _>::new_with_key_pair_and_seed(
        &mut UnwrapErr(SysRng),
        keypair,
        oprf_seed,
    );

    let ClientRegistrationStartResult {
        message,
        state: client,
    } = ClientRegistration::<Default>::start(&mut UnwrapErr(SysRng), PASSWORD.as_bytes()).unwrap();
    let km = server_setup.key_material_info(&[]);
    let mut ikm = Array::default();
    Hkdf::<OprfHash<Default>>::from_prk(&km.ikm.0)
        .unwrap()
        .expand_multi_info(&km.info, &mut ikm)
        .unwrap();
    let ServerRegistrationStartResult { message, .. } =
        ServerRegistration::start_with_key_material(&server_setup, ikm, message).unwrap();
    let ClientRegistrationFinishResult { message, .. } = client
        .finish(
            &mut UnwrapErr(SysRng),
            PASSWORD.as_bytes(),
            message,
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let file = ServerRegistration::finish(message);

    let ClientLoginStartResult {
        message,
        state: client,
    } = ClientLogin::<Default>::start(&mut UnwrapErr(SysRng), PASSWORD.as_bytes()).unwrap();
    let km = server_setup.key_material_info(&[]);
    let mut ikm = Array::default();
    Hkdf::<OprfHash<Default>>::from_prk(&km.ikm.0)
        .unwrap()
        .expand_multi_info(&km.info, &mut ikm)
        .unwrap();
    let builder = ServerLogin::builder_with_key_material(
        &mut UnwrapErr(SysRng),
        &server_setup,
        ikm,
        Some(file),
        message,
        ServerLoginParameters::default(),
    )
    .unwrap();
    let shared_secret = builder.private_key().0.ke_diffie_hellman(builder.data());
    let ServerLoginStartResult {
        message,
        state: server,
        ..
    } = builder.build(shared_secret).unwrap();
    let ClientLoginFinishResult { message, .. } = client
        .finish(
            &mut UnwrapErr(SysRng),
            PASSWORD.as_bytes(),
            message,
            ClientLoginFinishParameters::default(),
        )
        .unwrap();
    server
        .finish(message, ServerLoginParameters::default())
        .unwrap();
}
