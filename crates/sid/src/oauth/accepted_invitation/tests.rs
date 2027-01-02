use super::*;

/// A request names an invite by its code or by a notice's reference, and the
/// reference alone is read when both are there; a reference that cannot be
/// one names nothing, never the code beside it.
/// Bug prevented: a malformed reference falling back to another invite.
#[test]
fn a_request_names_one_invite() {
    use base64::Engine as _;
    let id = InviteId::generate();
    let reference =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id.as_uuid().as_bytes());
    let named = NamedInvite::from_parameters;
    assert_eq!(named(None, None), None);
    assert_eq!(
        named(Some("ABCD2345"), None),
        Some(NamedInvite::Code("ABCD2345".into()))
    );
    for code in [None, Some("ABCD2345")] {
        assert_eq!(
            named(code, Some(&reference)),
            Some(NamedInvite::Reference(id))
        );
        for malformed in ["", "ABCD2345", "not base64!"] {
            assert_eq!(named(code, Some(malformed)), None, "{malformed:?}");
        }
    }
}
