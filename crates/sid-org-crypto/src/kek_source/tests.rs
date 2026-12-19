use super::*;
use secrecy::ExposeSecret;

#[tokio::test]
async fn env_source_returns_kek() {
    let kek = [0xAB; 32];
    let src = EnvVarKekSource::new(kek, 7);
    assert_eq!(src.current_version().await.unwrap(), 7);
    let fetched = src.fetch_kek(7).await.unwrap();
    assert_eq!(fetched.expose_secret(), &kek);
    assert_eq!(src.kind(), "env");
}

#[tokio::test]
async fn env_source_rejects_wrong_version() {
    let src = EnvVarKekSource::new([0u8; 32], 1);
    assert!(matches!(
        src.fetch_kek(2).await.unwrap_err(),
        OrgCryptoError::KekVersionMismatch { have: 1, need: 2 }
    ));
}

#[test]
fn env_source_from_env_parses_hex() {
    // SAFETY: nextest runs each test in its own process and this test starts
    // no threads, so nothing reads the environment concurrently.
    unsafe {
        std::env::set_var(
            "SID_CLUSTER_KEK",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        );
        std::env::set_var("SID_CLUSTER_KEK_VERSION", "3");
    }
    let src = EnvVarKekSource::from_env().unwrap();
    assert_eq!(src.version, 3);
    assert_eq!(src.kek[0], 0x01);
    assert_eq!(src.kek[31], 0x20);
    // SAFETY: as above.
    unsafe {
        std::env::remove_var("SID_CLUSTER_KEK");
        std::env::remove_var("SID_CLUSTER_KEK_VERSION");
    }
}

// Without its version selector the KEK has no proven version: refused,
// never taken as version 1, and a selector that is not a number is
// refused rather than ignored.
#[test]
fn env_source_requires_its_version() {
    // SAFETY: nextest runs each test in its own process and this test starts
    // no threads, so nothing reads the environment concurrently.
    unsafe {
        std::env::set_var(
            "SID_CLUSTER_KEK",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        );
        std::env::remove_var("SID_CLUSTER_KEK_VERSION");
    }
    assert!(matches!(
        EnvVarKekSource::from_env().map(|_| ()),
        Err(OrgCryptoError::KekUnavailable(_))
    ));
    // SAFETY: as above.
    unsafe { std::env::set_var("SID_CLUSTER_KEK_VERSION", "one") };
    assert!(matches!(
        EnvVarKekSource::from_env().map(|_| ()),
        Err(OrgCryptoError::KekUnavailable(_))
    ));
    // SAFETY: as above.
    unsafe {
        std::env::remove_var("SID_CLUSTER_KEK");
        std::env::remove_var("SID_CLUSTER_KEK_VERSION");
    }
}

#[test]
fn env_source_rejects_missing() {
    // SAFETY: nextest runs each test in its own process and this test starts
    // no threads, so nothing reads the environment concurrently.
    unsafe { std::env::remove_var("SID_CLUSTER_KEK") };
    match EnvVarKekSource::from_env() {
        Err(OrgCryptoError::KekUnavailable(_)) => {}
        other => panic!("expected KekUnavailable, got {:?}", other.map(|_| ())),
    }
}
