use super::*;

fn make_proof() -> DPopProof {
    DPopProof::new(
        "unique-jti-123",
        HttpMethod::Post,
        "https://sid.example.com/token",
        "thumbprint_abc",
    )
}

#[test]
fn test_dpop_proof_new() {
    let proof = make_proof();
    assert_eq!(proof.jti, "unique-jti-123");
    assert_eq!(proof.htm, HttpMethod::Post);
    assert_eq!(proof.htu, "https://sid.example.com/token");
    assert_eq!(proof.jwk_thumbprint, "thumbprint_abc");
    assert!(proof.nonce.is_none());
    assert!(proof.ath.is_none());
    assert!(!proof.is_expired());
}

#[test]
fn test_dpop_proof_expired() {
    let mut proof = make_proof();
    proof.iat = Timestamp::now() - jiff::SignedDuration::from_secs(200);
    assert!(proof.is_expired());
}

#[test]
fn test_dpop_proof_not_expired() {
    let proof = make_proof();
    assert!(!proof.is_expired());
}

#[test]
fn test_dpop_binding() {
    let binding = DPopBinding::new("thumbprint_abc");
    assert_eq!(binding.jkt, "thumbprint_abc");
}

#[test]
fn test_dpop_binding_matches_proof() {
    let binding = DPopBinding::new("thumbprint_abc");
    let proof = make_proof();
    assert!(binding.matches_proof(&proof));
}

#[test]
fn test_dpop_binding_rejects_wrong_proof() {
    let binding = DPopBinding::new("different_thumbprint");
    let proof = make_proof();
    assert!(!binding.matches_proof(&proof));
}

#[test]
fn test_http_method_as_str() {
    assert_eq!(HttpMethod::Get.as_str(), "GET");
    assert_eq!(HttpMethod::Post.as_str(), "POST");
    assert_eq!(HttpMethod::Delete.as_str(), "DELETE");
}

#[test]
fn test_http_method_serde() {
    let m = HttpMethod::Put;
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(json, "\"PUT\"");
    let parsed: HttpMethod = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, HttpMethod::Put);
}

#[test]
fn test_dpop_proof_serde_roundtrip() {
    let mut proof = make_proof();
    proof.nonce = Some("server-nonce-456".into());
    proof.ath = Some("base64url_hash".into());

    let json = serde_json::to_string(&proof).unwrap();
    let parsed: DPopProof = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.jti, "unique-jti-123");
    assert_eq!(parsed.nonce.as_deref(), Some("server-nonce-456"));
    assert_eq!(parsed.ath.as_deref(), Some("base64url_hash"));
}
