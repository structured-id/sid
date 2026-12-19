use super::*;

#[test]
fn test_email_label_roundtrip() {
    for label in [
        EmailLabel::Personal,
        EmailLabel::Work,
        EmailLabel::School,
        EmailLabel::Other,
        EmailLabel::Custom,
    ] {
        let parsed: EmailLabel = label.as_str().parse().unwrap();
        assert_eq!(parsed, label);
    }
}

/// A stored label that is no label is refused, never read as `Other`.
#[test]
fn test_email_label_unknown_is_refused() {
    assert!("unknown".parse::<EmailLabel>().is_err());
    assert!("home".parse::<EmailLabel>().is_err());
}

#[test]
fn test_email_label_serde() {
    let json = serde_json::to_string(&EmailLabel::Work).unwrap();
    assert_eq!(json, r#""work""#);
    let parsed: EmailLabel = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, EmailLabel::Work);
}

#[test]
fn test_profile_email_id_unique() {
    let a = ProfileEmailId::new();
    let b = ProfileEmailId::new();
    assert_ne!(a, b);
}
