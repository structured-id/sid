use super::*;
use sid_infra::grpc_error::extract_error_info;
use tonic::Code;

/// Email provider refusals answer with the code and reason clients branch on.
#[test]
fn refusals_keep_their_status() {
    for (refused, code, expected) in [
        (
            EmailProviderError::InvalidField {
                field: "xoauth2_provider",
                reason: "required when auth_type is XOAUTH2".into(),
            },
            Code::InvalidArgument,
            "INVALID_FIELD_VALUE",
        ),
        (
            EmailProviderError::Internal,
            Code::Internal,
            "INTERNAL_ERROR",
        ),
    ] {
        let status = refusal(refused);
        assert_eq!(status.code(), code, "{status:?}");
        assert_eq!(extract_error_info(&status).expect("ErrorInfo").0, expected);
    }
    let expected = not_configured("email");
    let status = refusal(EmailProviderError::NotConfigured);
    assert_eq!(status.code(), expected.code());
    assert_eq!(
        extract_error_info(&status).expect("ErrorInfo").0,
        extract_error_info(&expected).expect("ErrorInfo").0
    );
}
