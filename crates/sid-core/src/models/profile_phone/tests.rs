use super::*;

#[test]
fn test_formatted_e164_without_extension() {
    let phone = ProfilePhone {
        id: ProfilePhoneId::new(),
        profile_id: ProfileId::generate(),
        e164: 380501234567,
        extension: None,
        label: PhoneLabel::Mobile,
        custom_label: None,
        is_primary: true,
        can_receive_sms: true,
        can_receive_fax: false,
        can_receive_voice: true,
        verified: true,
        verified_at: Some(Timestamp::now()),
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    };
    assert_eq!(phone.formatted_e164(), "+380501234567");
}

#[test]
fn test_formatted_e164_with_extension() {
    let phone = ProfilePhone {
        id: ProfilePhoneId::new(),
        profile_id: ProfileId::generate(),
        e164: 14185551234,
        extension: Some(102),
        label: PhoneLabel::Work,
        custom_label: None,
        is_primary: false,
        can_receive_sms: false,
        can_receive_fax: true,
        can_receive_voice: true,
        verified: false,
        verified_at: None,
        created_at: Timestamp::now(),
        updated_at: Timestamp::now(),
    };
    assert_eq!(phone.formatted_e164(), "+14185551234;ext=102");
}

#[test]
fn test_phone_label_roundtrip() {
    for label in [
        PhoneLabel::Mobile,
        PhoneLabel::Home,
        PhoneLabel::Work,
        PhoneLabel::Fax,
        PhoneLabel::Pager,
        PhoneLabel::Main,
        PhoneLabel::Other,
        PhoneLabel::Custom,
    ] {
        let parsed: PhoneLabel = label.as_str().parse().unwrap();
        assert_eq!(parsed, label);
    }
}

/// A stored label that is no label is refused. Bug prevented: an
/// unknown or differently spelled stored label read as `Other`, so
/// damage changed a contact's label without a trace.
#[test]
fn test_phone_label_unknown_is_refused() {
    assert!("unknown".parse::<PhoneLabel>().is_err());
    assert!("WORK".parse::<PhoneLabel>().is_err());
    assert!("cell".parse::<PhoneLabel>().is_err());
}

#[test]
fn test_phone_label_serde() {
    let json = serde_json::to_string(&PhoneLabel::Mobile).unwrap();
    assert_eq!(json, r#""mobile""#);
    let parsed: PhoneLabel = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, PhoneLabel::Mobile);
}

#[test]
fn test_profile_phone_id_unique() {
    let a = ProfilePhoneId::new();
    let b = ProfilePhoneId::new();
    assert_ne!(a, b);
}
