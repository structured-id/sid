use super::*;

/// Each stored mode, method and provider reads back as itself.
#[test]
fn stored_values_read_back() {
    for mode in [
        SmtpEncryption::None,
        SmtpEncryption::SslTls,
        SmtpEncryption::Starttls,
    ] {
        assert_eq!(mode.as_str().parse::<SmtpEncryption>(), Ok(mode));
    }
    for method in [
        SmtpAuthMethod::None,
        SmtpAuthMethod::UsernamePassword,
        SmtpAuthMethod::XOAuth2,
    ] {
        assert_eq!(method.as_str().parse::<SmtpAuthMethod>(), Ok(method));
    }
    for provider in [XOAuth2Provider::M365, XOAuth2Provider::Google] {
        assert_eq!(provider.as_str().parse::<XOAuth2Provider>(), Ok(provider));
    }
}

/// Bug prevented: an unknown stored value read as a default, so a damaged
/// configuration sent mail with another encryption, or with no
/// authentication at all. It is refused instead.
#[test]
fn an_unknown_stored_value_is_refused() {
    assert!("tls".parse::<SmtpEncryption>().is_err());
    assert!("".parse::<SmtpEncryption>().is_err());
    assert!("password".parse::<SmtpAuthMethod>().is_err());
    assert!("".parse::<SmtpAuthMethod>().is_err());
    assert!("azure".parse::<XOAuth2Provider>().is_err());
}
