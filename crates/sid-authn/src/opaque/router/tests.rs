use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

use sid_plugin::crypto::{
    CurveId, LoginState, OpaqueError, OpaqueOperations, OpaqueSetupHandle, StoredCredential,
};

use super::*;
use crate::opaque::{P256Opaque, P384Opaque, P521Opaque, PallasOpaque, RistrettoOpaque};

/// `provider` with a fresh setup of its own suite.
fn with_setup(
    provider: Box<dyn OpaqueOperations>,
) -> (Box<dyn OpaqueOperations>, OpaqueSetupHandle) {
    let setup = provider.create_setup(None).unwrap();
    (provider, setup)
}

/// A Ristretto255 primary retaining every other suite, each with its own setup.
fn build_ristretto_router() -> OpaqueRouter {
    let (primary, setup) = with_setup(Box::new(RistrettoOpaque::new()));
    let retained: [Box<dyn OpaqueOperations>; 4] = [
        Box::new(PallasOpaque::new()),
        Box::new(P256Opaque::new()),
        Box::new(P384Opaque::new()),
        Box::new(P521Opaque::new()),
    ];
    retained
        .into_iter()
        .fold(OpaqueRouter::new(primary, setup), |router, provider| {
            let (provider, setup) = with_setup(provider);
            router.retaining(provider, setup).unwrap()
        })
}

/// A Pallas primary and nothing retained, as a deployment builds it.
fn build_pallas_router() -> OpaqueRouter {
    let (primary, setup) = with_setup(Box::new(PallasOpaque::new()));
    OpaqueRouter::new(primary, setup)
}

#[test]
fn test_primary_curve() {
    let router = build_ristretto_router();
    assert_eq!(router.primary_curve(), CurveId::Ristretto255);

    let router = build_pallas_router();
    assert_eq!(router.primary_curve(), CurveId::Pallas);
}

#[test]
fn test_supports_curve() {
    let router = build_ristretto_router();
    assert!(router.supports_curve(CurveId::Ristretto255));
    assert!(router.supports_curve(CurveId::Pallas));
    assert!(router.supports_curve(CurveId::P256));
    assert!(router.supports_curve(CurveId::P384));
    assert!(router.supports_curve(CurveId::P521));
}

#[test]
fn test_supported_curves() {
    let router = build_ristretto_router();
    let curves = router.supported_curves();
    assert!(curves.contains(&CurveId::Ristretto255));
    assert!(curves.contains(&CurveId::Pallas));
    assert!(curves.contains(&CurveId::P256));
    assert!(curves.contains(&CurveId::P384));
    assert!(curves.contains(&CurveId::P521));
    assert_eq!(curves.len(), 5);
}

#[test]
fn test_full_flow_via_router() {
    use crate::opaque::ristretto::DefaultCipherSuite;
    use sid_opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters,
    };

    let router = build_ristretto_router();
    let credential_id = b"bob@sid.example.com";
    let password = b"hunter2-but-longer";

    // --- Registration via router ---
    let mut rng = UnwrapErr(SysRng);
    let client_reg_start =
        ClientRegistration::<DefaultCipherSuite>::start(&mut rng, password).unwrap();
    let client_reg_request = client_reg_start.message.serialize().to_vec();

    let (server_reg_response, _) = router
        .registration_start(&client_reg_request, credential_id)
        .unwrap();

    let server_reg_msg = sid_opaque_ke::RegistrationResponse::<DefaultCipherSuite>::deserialize(
        &server_reg_response,
    )
    .unwrap();
    let client_reg_finish = client_reg_start
        .state
        .finish(
            &mut rng,
            password,
            server_reg_msg,
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let upload_bytes = client_reg_finish.message.serialize().to_vec();

    let stored = router.registration_finish(&upload_bytes).unwrap();
    assert_eq!(stored.curve, CurveId::Ristretto255);
    assert_eq!(stored.setup, router.primary_setup_id());

    // --- Login via router ---
    let client_login_start = ClientLogin::<DefaultCipherSuite>::start(&mut rng, password).unwrap();
    let client_login_request = client_login_start.message.serialize().to_vec();

    let (server_login_response, login_state) = router
        .login_start(&stored, &client_login_request, credential_id, &[])
        .unwrap();

    let server_login_msg = sid_opaque_ke::CredentialResponse::<DefaultCipherSuite>::deserialize(
        &server_login_response,
    )
    .unwrap();
    let client_login_finish = client_login_start
        .state
        .finish(
            &mut rng,
            password,
            server_login_msg,
            ClientLoginFinishParameters::default(),
        )
        .unwrap();
    let finalization_bytes = client_login_finish.message.serialize().to_vec();

    let session_key = router
        .login_finish(&login_state, &finalization_bytes, &[])
        .unwrap();
    assert_eq!(
        session_key.expose_secret(),
        &client_login_finish.session_key[..]
    );
}

/// Retaining a setup the router already serves is refused: one setup is
/// held once.
#[test]
fn the_same_setup_twice_is_refused() {
    let (primary, setup) = with_setup(Box::new(PallasOpaque::new()));
    let again = primary.setup_from_bytes(&setup.0).unwrap();
    let router = OpaqueRouter::new(primary, setup);
    assert!(matches!(
        router.retaining(Box::new(PallasOpaque::new()), again),
        Err(OpaqueError::InvalidSetup(_))
    ));
}

/// A Pallas registration under `router`'s primary setup for
/// `credential_id` and `password`: the stored record.
fn register_pallas(
    router: &OpaqueRouter,
    credential_id: &[u8],
    password: &[u8],
) -> StoredCredential {
    use sid_opaque_ke::{ClientRegistration, ClientRegistrationFinishParameters};
    use sid_pake_core::pallas_opaque::PallasCipherSuite;
    let mut rng = UnwrapErr(SysRng);
    let start = ClientRegistration::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, _) = router
        .registration_start(&start.message.serialize(), credential_id)
        .unwrap();
    let upload = start
        .state
        .finish(
            &mut rng,
            password,
            sid_opaque_ke::RegistrationResponse::<PallasCipherSuite>::deserialize(&response)
                .unwrap(),
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    router
        .registration_finish(&upload.message.serialize())
        .unwrap()
}

/// A credential registered under setup S1 is refused by a router serving
/// only another setup S2 of the same curve (S1 lost and a new one created):
/// S2 is never handed to S1's record. Bug prevented: the router selected the
/// suite by curve alone and ran the record against S2.
#[test]
fn a_credential_of_another_setup_of_the_same_curve_is_refused() {
    let s1 = build_pallas_router();
    let stored = register_pallas(&s1, b"dave@sid.example.com", b"first-setup-password");
    let s2 = build_pallas_router();
    let mut rng = UnwrapErr(SysRng);
    let login =
        sid_opaque_ke::ClientLogin::<sid_pake_core::pallas_opaque::PallasCipherSuite>::start(
            &mut rng,
            b"first-setup-password",
        )
        .unwrap();
    let result = s2.login_start(
        &stored,
        &login.message.serialize(),
        b"dave@sid.example.com",
        &[],
    );
    assert!(
        matches!(result, Err(OpaqueError::UnknownSetup(id)) if id == stored.setup),
        "{result:?}"
    );
}

/// An earlier setup of the primary's own curve, retained, still signs its
/// credentials in under that setup, while new registrations record the new
/// primary.
#[test]
fn a_retained_setup_of_the_same_curve_signs_in_under_itself() {
    use sid_opaque_ke::{ClientLogin, ClientLoginFinishParameters};
    use sid_pake_core::pallas_opaque::PallasCipherSuite;

    let (old_provider, old_setup) = with_setup(Box::new(PallasOpaque::new()));
    let kept = old_provider.setup_from_bytes(&old_setup.0).unwrap();
    let earlier = OpaqueRouter::new(old_provider, old_setup);
    let (credential_id, password) = (b"erin@sid.example.com", b"earlier-setup-password");
    let stored = register_pallas(&earlier, credential_id, password);

    let (primary, setup) = with_setup(Box::new(PallasOpaque::new()));
    let router = OpaqueRouter::new(primary, setup)
        .retaining(Box::new(PallasOpaque::new()), kept)
        .unwrap();
    assert_ne!(router.primary_setup_id(), stored.setup);
    let mut rng = UnwrapErr(SysRng);
    let login = ClientLogin::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, state) = router
        .login_start(&stored, &login.message.serialize(), credential_id, &[])
        .unwrap();
    let finish = login
        .state
        .finish(
            &mut rng,
            password,
            sid_opaque_ke::CredentialResponse::<PallasCipherSuite>::deserialize(&response).unwrap(),
            ClientLoginFinishParameters::default(),
        )
        .unwrap();
    let key = router
        .login_finish(&state, &finish.message.serialize(), &[])
        .unwrap();
    assert_eq!(key.expose_secret(), &finish.session_key[..]);
}

/// A retained suite's credential signs in under that suite's own setup.
#[test]
fn a_retained_suite_signs_in_under_its_own_setup() {
    use crate::opaque::ristretto::DefaultCipherSuite;
    use sid_opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters,
    };

    let (retained, retained_setup) = with_setup(Box::new(RistrettoOpaque::new()));
    // Its credential registered while Ristretto255 was primary, under its setup.
    let earlier = OpaqueRouter::new(
        Box::new(RistrettoOpaque::new()),
        retained.setup_from_bytes(&retained_setup.0).unwrap(),
    );
    let (credential_id, password) = (b"carol@sid.example.com", b"retained-password");
    let mut rng = UnwrapErr(SysRng);
    let start = ClientRegistration::<DefaultCipherSuite>::start(&mut rng, password).unwrap();
    let (response, _) = earlier
        .registration_start(&start.message.serialize(), credential_id)
        .unwrap();
    let upload = start
        .state
        .finish(
            &mut rng,
            password,
            sid_opaque_ke::RegistrationResponse::<DefaultCipherSuite>::deserialize(&response)
                .unwrap(),
            ClientRegistrationFinishParameters::default(),
        )
        .unwrap();
    let stored = earlier
        .registration_finish(&upload.message.serialize())
        .unwrap();

    // Now Pallas is primary and Ristretto255 is retained with that setup.
    let (primary, setup) = with_setup(Box::new(PallasOpaque::new()));
    let router = OpaqueRouter::new(primary, setup)
        .retaining(retained, retained_setup)
        .unwrap();
    let login = ClientLogin::<DefaultCipherSuite>::start(&mut rng, password).unwrap();
    let (response, state) = router
        .login_start(&stored, &login.message.serialize(), credential_id, &[])
        .unwrap();
    let finish = login
        .state
        .finish(
            &mut rng,
            password,
            sid_opaque_ke::CredentialResponse::<DefaultCipherSuite>::deserialize(&response)
                .unwrap(),
            ClientLoginFinishParameters::default(),
        )
        .unwrap();
    let key = router
        .login_finish(&state, &finish.message.serialize(), &[])
        .unwrap();
    assert_eq!(key.expose_secret(), &finish.session_key[..]);
}

/// A stored credential of a suite the router holds no setup for is refused.
/// Bug prevented: the router handed its one primary setup to whichever
/// provider matched the credential's curve, so a P-256 record was run
/// against the Pallas setup instead of being refused.
#[test]
fn a_credential_without_its_own_setup_is_refused() {
    let router = build_pallas_router();
    let p256 = P256Opaque::new().create_setup(None).unwrap();
    let cred = StoredCredential {
        curve: CurveId::P256,
        setup: sid_plugin::crypto::OpaqueSetupId::of(CurveId::P256, &p256),
        data: vec![0; 64],
    };
    let result = router.login_start(&cred, b"request", b"id", &[]);
    assert!(
        matches!(result, Err(OpaqueError::UnknownSetup(_))),
        "{result:?}"
    );
}

/// A record naming a held setup under another curve is refused rather than
/// run by that setup's provider.
#[test]
fn a_record_whose_curve_differs_from_its_setup_is_refused() {
    let router = build_pallas_router();
    let cred = StoredCredential {
        curve: CurveId::P256,
        setup: router.primary_setup_id(),
        data: vec![0; 64],
    };
    let result = router.login_start(&cred, b"request", b"id", &[]);
    assert!(
        matches!(result, Err(OpaqueError::CurveMismatch { .. })),
        "{result:?}"
    );
}

/// A login begun under setup S1 finishes only under S1: a router that no
/// longer holds S1 refuses it, even with another setup of the same curve.
/// Bug prevented: the finish took the first provider of the state's curve,
/// so an exchange begun under one setup was completed by another.
#[test]
fn a_login_begun_under_a_setup_finishes_only_under_it() {
    use sid_opaque_ke::{ClientLogin, ClientLoginFinishParameters};
    use sid_pake_core::pallas_opaque::PallasCipherSuite;

    let first = build_pallas_router();
    let (credential_id, password) = (b"frank@sid.example.com", b"first-setup-password");
    let stored = register_pallas(&first, credential_id, password);
    let mut rng = UnwrapErr(SysRng);
    let login = ClientLogin::<PallasCipherSuite>::start(&mut rng, password).unwrap();
    let (response, state) = first
        .login_start(&stored, &login.message.serialize(), credential_id, &[])
        .unwrap();
    let finish = login
        .state
        .finish(
            &mut rng,
            password,
            sid_opaque_ke::CredentialResponse::<PallasCipherSuite>::deserialize(&response).unwrap(),
            ClientLoginFinishParameters::default(),
        )
        .unwrap();

    let replaced = build_pallas_router();
    let result = replaced.login_finish(&state, &finish.message.serialize(), &[]);
    assert!(
        matches!(result, Err(OpaqueError::UnknownSetup(id)) if id == stored.setup),
        "{result:?}"
    );
    let key = first
        .login_finish(&state, &finish.message.serialize(), &[])
        .unwrap();
    assert_eq!(key.expose_secret(), &finish.session_key[..]);
}

#[test]
fn test_empty_login_state_rejected() {
    let router = build_ristretto_router();
    let result = router.login_finish(&LoginState(vec![]), b"finalization", &[]);
    assert!(matches!(result, Err(OpaqueError::Deserialization(_))));
}

#[test]
fn test_invalid_curve_byte_rejected() {
    let router = build_ristretto_router();
    let state = [router.primary_setup_id().0.as_slice(), &[255, 0, 1, 2]].concat();
    let result = router.login_finish(&LoginState(state), b"finalization", &[]);
    assert!(matches!(result, Err(OpaqueError::Deserialization(_))));
}

#[test]
fn test_fake_login_start_returns_response() {
    use crate::opaque::ristretto::DefaultCipherSuite;
    use sid_opaque_ke::ClientLogin;

    let router = build_ristretto_router();
    let password = b"doesnt-matter-password";
    let fake_credential_id = b"nonexistent@sid.example.com";

    // Generate a real client login request
    let mut rng = UnwrapErr(SysRng);
    let client_login_start = ClientLogin::<DefaultCipherSuite>::start(&mut rng, password).unwrap();
    let client_request = client_login_start.message.serialize().to_vec();

    // Fake login should produce a response (not error)
    let response = router
        .fake_login_start(&client_request, fake_credential_id)
        .unwrap();
    assert!(!response.is_empty());

    // Response should be deserializable as a CredentialResponse
    let parsed = sid_opaque_ke::CredentialResponse::<DefaultCipherSuite>::deserialize(&response);
    assert!(parsed.is_ok());
}

#[test]
fn test_fake_login_client_cannot_finish() {
    use crate::opaque::ristretto::DefaultCipherSuite;
    use sid_opaque_ke::{ClientLogin, ClientLoginFinishParameters};

    let router = build_ristretto_router();
    let password = b"any-password";
    let fake_credential_id = b"nonexistent@sid.example.com";

    let mut rng = UnwrapErr(SysRng);
    let client_login_start = ClientLogin::<DefaultCipherSuite>::start(&mut rng, password).unwrap();
    let client_request = client_login_start.message.serialize().to_vec();

    let response = router
        .fake_login_start(&client_request, fake_credential_id)
        .unwrap();

    // Client should fail to finish login with fake response
    let server_msg =
        sid_opaque_ke::CredentialResponse::<DefaultCipherSuite>::deserialize(&response).unwrap();
    let result = client_login_start.state.finish(
        &mut rng,
        password,
        server_msg,
        ClientLoginFinishParameters::default(),
    );
    assert!(result.is_err());
}
