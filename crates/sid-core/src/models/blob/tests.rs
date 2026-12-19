use super::*;

#[test]
fn test_blob_storage_status_serde_roundtrip() {
    let statuses = vec![
        BlobStorageStatus::Local,
        BlobStorageStatus::SaasVault,
        BlobStorageStatus::External,
        BlobStorageStatus::Deleted,
    ];
    for status in statuses {
        let json = serde_json::to_string(&status).unwrap();
        let deserialized: BlobStorageStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(status, deserialized);
    }
}

#[test]
fn test_blob_storage_status_snake_case() {
    assert_eq!(
        serde_json::to_string(&BlobStorageStatus::SaasVault).unwrap(),
        "\"saas_vault\""
    );
    assert_eq!(
        serde_json::to_string(&BlobStorageStatus::Local).unwrap(),
        "\"local\""
    );
}

#[test]
fn test_encrypted_blob_serde() {
    let blob = EncryptedBlob {
        ciphertext: vec![1, 2, 3, 4, 5],
        nonce: [42; 12],
        version: 7,
        updated_at: Timestamp::now(),
    };
    let json = serde_json::to_string(&blob).unwrap();
    let deserialized: EncryptedBlob = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.version, 7);
    assert_eq!(deserialized.nonce, [42; 12]);
    assert_eq!(deserialized.ciphertext, vec![1, 2, 3, 4, 5]);
}

#[test]
fn test_blob_meta_serde() {
    let meta = BlobMeta {
        version: 3,
        size_bytes: 1024,
        updated_at: Timestamp::now(),
        storage_status: BlobStorageStatus::SaasVault,
    };
    let json = serde_json::to_string(&meta).unwrap();
    let deserialized: BlobMeta = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.version, 3);
    assert_eq!(deserialized.size_bytes, 1024);
    assert_eq!(deserialized.storage_status, BlobStorageStatus::SaasVault);
}

#[test]
fn test_blob_error_display() {
    let err = BlobError::VersionConflict {
        expected: 5,
        actual: 6,
    };
    assert_eq!(err.to_string(), "version conflict: expected 5, found 6");

    let err = BlobError::NotFound;
    assert_eq!(err.to_string(), "blob not found");

    let err = BlobError::Storage("connection refused".into());
    assert_eq!(err.to_string(), "blob storage error: connection refused");
}
