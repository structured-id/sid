use super::*;

#[test]
fn test_invite_id_unique() {
    let id1 = InviteId::generate();
    let id2 = InviteId::generate();
    assert_ne!(id1, id2);
}

#[test]
fn test_invite_status_default() {
    assert_eq!(InviteStatus::default(), InviteStatus::Active);
}

#[test]
fn test_invite_status_serde() {
    let s = InviteStatus::Consumed;
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(json, "\"consumed\"");
    let parsed: InviteStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, InviteStatus::Consumed);
}

#[test]
fn test_invite_status_as_str() {
    assert_eq!(InviteStatus::Active.as_str(), "active");
    assert_eq!(InviteStatus::Consumed.as_str(), "consumed");
    assert_eq!(InviteStatus::Revoked.as_str(), "revoked");
    assert_eq!(InviteStatus::Expired.as_str(), "expired");
}

fn make_test_invite() -> Invite {
    Invite {
        id: InviteId::generate(),
        code: "ABCD1234".to_string(),
        created_by: InviteCreator::Profile(ProfileId::generate()),
        created_by_name: "Admin".to_string(),
        metadata: std::collections::HashMap::new(),
        max_uses: 1,
        use_count: 0,
        expires_at: None,
        active: true,
        page: None,
        receiver: None,
        display: None,
        addressee: None,
        created_at: Timestamp::now(),
    }
}

#[test]
fn test_invite_status_active() {
    let invite = make_test_invite();
    assert_eq!(invite.status(), InviteStatus::Active);
    assert!(invite.is_usable());
}

#[test]
fn test_invite_status_consumed() {
    let mut invite = make_test_invite();
    invite.use_count = 1;
    assert_eq!(invite.status(), InviteStatus::Consumed);
    assert!(!invite.is_usable());
}

#[test]
fn test_invite_status_consumed_unlimited() {
    let mut invite = make_test_invite();
    invite.max_uses = 0; // unlimited
    invite.use_count = 999;
    assert_eq!(invite.status(), InviteStatus::Active);
    assert!(invite.is_usable());
}

#[test]
fn test_invite_status_revoked() {
    let mut invite = make_test_invite();
    invite.revoke();
    assert_eq!(invite.status(), InviteStatus::Revoked);
    assert!(!invite.is_usable());
}

#[test]
fn test_invite_status_expired() {
    let mut invite = make_test_invite();
    invite.expires_at = Some(Timestamp::now() - jiff::SignedDuration::from_hours(1));
    assert_eq!(invite.status(), InviteStatus::Expired);
    assert!(!invite.is_usable());
}

#[test]
fn test_invite_revoke_overrides_expiry() {
    let mut invite = make_test_invite();
    invite.expires_at = Some(Timestamp::now() + jiff::SignedDuration::from_hours(24));
    invite.revoke();
    assert_eq!(invite.status(), InviteStatus::Revoked);
}

/// A usable invite can be accepted; one that ended only gives back what was
/// committed within the recovery window, and never to somebody new.
/// Bug prevented: a used-up or revoked invitation accepted again by another
/// account, or its result recreated by a sign-in long after it ended.
#[test]
fn an_ended_invite_gives_back_only_a_recent_acceptance() {
    let now = Timestamp::now();
    let hours = jiff::SignedDuration::from_hours;
    let since = now - hours(24);
    let (recent, old) = (Some(now - hours(1)), Some(now - hours(25)));
    let nothing = InvitationStanding::default();
    let accepted = |accepted_at| InvitationStanding {
        accepted_at,
        ..nothing
    };
    let registered = |redeemed_at| InvitationStanding {
        redeemed_at,
        ..nothing
    };

    let usable = make_test_invite();
    assert!(usable.admits_acceptance(nothing, since));
    assert!(usable.admits_acceptance(accepted(old), since));

    let mut used_up = make_test_invite();
    used_up.use_count = 1;
    assert!(used_up.admits_acceptance(registered(recent), since));
    assert!(used_up.admits_acceptance(accepted(recent), since));
    assert!(!used_up.admits_acceptance(registered(old), since));
    assert!(!used_up.admits_acceptance(accepted(old), since));
    assert!(!used_up.admits_acceptance(nothing, since));

    let mut revoked = make_test_invite();
    revoked.revoke();
    let mut expired = make_test_invite();
    expired.expires_at = Some(now - hours(1));
    for ended in [revoked, expired] {
        assert!(ended.admits_acceptance(accepted(recent), since));
        assert!(!ended.admits_acceptance(accepted(old), since));
        assert!(!ended.admits_acceptance(registered(recent), since));
        assert!(!ended.admits_acceptance(nothing, since));
    }
}

/// The data of an application is kept as it is up to its limit, and is never
/// printed.
#[test]
fn an_application_payload_is_bounded_and_not_shown() {
    for bytes in [
        vec![],
        vec![0, 0xff, b'\n'],
        vec![7; MAX_APPLICATION_PAYLOAD],
    ] {
        let kept = ApplicationPayload::new(bytes.clone()).expect("within the limit");
        assert_eq!(kept.as_bytes(), bytes);
    }
    assert!(ApplicationPayload::new(vec![7; MAX_APPLICATION_PAYLOAD + 1]).is_none());
    let shown = format!("{:?}", ApplicationPayload::new(b"event-42".to_vec()));
    assert!(!shown.contains("event-42") && !shown.contains("101, 118"));
}

/// An invite is used only by the way its addressee shows it: a code uses one
/// addressed to nobody, and nothing else uses that one.
/// Bug prevented: a forwarded link registering somebody the invitation was
/// not sent to.
#[test]
fn an_invite_is_used_only_by_its_addressee() {
    let id = InviteId::generate();
    let addressees = [
        None,
        Some(InviteAddressee::Mailbox(vec![1])),
        Some(InviteAddressee::LocalHolder),
        Some(InviteAddressee::FederatedHolder),
        Some(InviteAddressee::FederatedMailbox(vec![1])),
    ];
    let admitted = |presented: PresentedInvite| {
        addressees.clone().map(|addressee| {
            let mut invite = make_test_invite();
            invite.addressee = addressee;
            invite.is_used_by(&presented)
        })
    };
    assert_eq!(
        admitted(PresentedInvite::Code("ABCD1234".into())),
        [true, false, false, false, false]
    );
    assert_eq!(
        admitted(PresentedInvite::ConfirmedMailbox(id)),
        [false, true, false, false, false]
    );
    assert_eq!(
        admitted(PresentedInvite::ConfirmedHolder(id)),
        [false, false, false, true, true]
    );
}

/// The two stored columns give back the addressee they were written from, and
/// a pair no addressee writes is an error, never an invite addressed to
/// nobody, which its bare code would use.
#[test]
fn an_addressee_is_read_from_its_columns_only() {
    for addressee in [
        InviteAddressee::Mailbox(vec![1, 2]),
        InviteAddressee::LocalHolder,
        InviteAddressee::FederatedHolder,
        InviteAddressee::FederatedMailbox(vec![1, 2]),
    ] {
        let read = InviteAddressee::from_columns(
            Some(addressee.kind()),
            addressee.sealed_mailbox().map(<[u8]>::to_vec),
        );
        assert_eq!(read.unwrap(), Some(addressee));
    }
    assert_eq!(InviteAddressee::from_columns(None, None).unwrap(), None);
    for (kind, mailbox) in [
        (Some("mailbox"), None),
        (Some("local_holder"), Some(vec![1])),
        (Some("somebody"), None),
        (None, Some(vec![1])),
    ] {
        assert!(InviteAddressee::from_columns(kind, mailbox).is_err());
    }
}

/// The platform and a site are read back as written, and half of a receiver
/// is an error. Bug prevented: a site's invite taken for the platform's,
/// whose confirmation would then count.
#[test]
fn a_receiver_is_read_from_its_columns_only() {
    let (organization, site) = (Uuid::now_v7(), Uuid::now_v7());
    for receiver in [
        InviteReceiver::Platform,
        InviteReceiver::Site { organization, site },
    ] {
        let (organization, site) = receiver.columns();
        let read = InviteReceiver::from_columns(Some(organization), Some(site));
        assert_eq!(read.unwrap(), Some(receiver));
    }
    assert_eq!(InviteReceiver::from_columns(None, None).unwrap(), None);
    for (organization, site) in [
        (Some(organization), None),
        (None, Some(site)),
        (Some(organization), Some(Uuid::nil())),
        (Some(Uuid::nil()), Some(site)),
    ] {
        assert!(InviteReceiver::from_columns(organization, site).is_err());
    }
}

// A confirmation survives the token that carries it in both forms, and a
// value of neither form is none. Bug prevented: the issuer's own word taken
// for a site's signed one, or the reverse.
#[test]
fn a_confirmation_keeps_its_form_in_a_token() {
    let own = InvitationConfirmation::Issuer(InviteId::generate());
    let signed = InvitationConfirmation::Site(br#"{"payload":"e30","signatures":[]}"#.to_vec());
    for confirmation in [own, signed] {
        let claim = confirmation.claim().unwrap();
        assert_eq!(
            InvitationConfirmation::from_claim(&claim),
            Some(confirmation)
        );
    }
    for other in [
        serde_json::json!("no identifier"),
        serde_json::json!(1),
        serde_json::json!([]),
        serde_json::Value::Null,
    ] {
        assert_eq!(InvitationConfirmation::from_claim(&other), None, "{other}");
    }
    assert_eq!(InvitationConfirmation::Site(b"text".to_vec()).claim(), None);
}

// What one sign-in keeps of an invitation reads back from its one column, and
// a column of another shape is a storage failure. Bug prevented: a truncated
// digest confirmed for a request nobody signed.
#[test]
fn a_kept_invitation_reads_back_from_its_column() {
    let requested = RequestedInvitation {
        invitation: InviteId::generate().into_uuid(),
        request: [7; 32],
    };
    let stored = requested.stored();
    assert_eq!(stored.len(), 48);
    assert_eq!(
        RequestedInvitation::from_stored(&stored).unwrap(),
        requested
    );
    for other in [&stored[..47], &stored[..16], &[]] {
        assert!(RequestedInvitation::from_stored(other).is_err());
    }
    assert!(RequestedInvitation::from_stored(&[stored.as_slice(), &[0]].concat()).is_err());

    let confirmation = InvitationConfirmation::Site(br#"{"payload":"e30"}"#.to_vec());
    let stored = confirmation.stored().unwrap();
    assert_eq!(
        InvitationConfirmation::from_stored(&stored).unwrap(),
        confirmation
    );
    assert!(InvitationConfirmation::from_stored(b"1").is_err());
}

#[test]
fn test_invite_serde_roundtrip() {
    let invite = make_test_invite();
    let json = serde_json::to_string(&invite).unwrap();
    let parsed: Invite = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.id, invite.id);
    assert_eq!(parsed.code, "ABCD1234");
    assert_eq!(parsed.max_uses, 1);
    assert!(parsed.active);
}

#[test]
fn test_generate_invite_code_length() {
    let code = generate_invite_code();
    assert_eq!(code.len(), INVITE_CODE_LENGTH);
}

#[test]
fn test_generate_invite_code_alphabet() {
    for _ in 0..100 {
        let code = generate_invite_code();
        for ch in code.chars() {
            assert!(
                INVITE_ALPHABET.contains(&(ch as u8)),
                "unexpected char: {}",
                ch
            );
        }
    }
}

#[test]
fn test_generate_invite_code_uniqueness() {
    let codes: std::collections::HashSet<String> =
        (0..100).map(|_| generate_invite_code()).collect();
    assert!(codes.len() >= 95, "too many collisions: {}", codes.len());
}

#[test]
fn test_normalize_invite_code() {
    assert_eq!(normalize_invite_code("abcd1234"), "ABCD1234");
    assert_eq!(normalize_invite_code("  ABCD1234  "), "ABCD1234");
    assert_eq!(normalize_invite_code("AbCd1234"), "ABCD1234");
}

/// The search pattern is a substring match in which the text's own
/// wildcards and escape character match themselves: "50%" finds "50%",
/// never every text starting with "50".
#[test]
fn test_search_pattern_escapes_wildcards() {
    let filter = |s: &str| InviteFilter {
        status: None,
        search: Some(s.to_string()),
    };
    assert_eq!(filter("abc").search_pattern().as_deref(), Some("%abc%"));
    assert_eq!(filter("50%").search_pattern().as_deref(), Some("%50\\%%"));
    assert_eq!(filter("a_b").search_pattern().as_deref(), Some("%a\\_b%"));
    assert_eq!(filter("a\\b").search_pattern().as_deref(), Some("%a\\\\b%"));
    assert_eq!(InviteFilter::default().search_pattern(), None);
}
