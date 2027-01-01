use super::*;

/// A username is verified and owned from the start, and has no contact row.
#[test]
fn username_signup_is_verified_by_construction() {
    let registration = NewRegistration::new(
        Profile::new(Some("alice")),
        SignupIdentifier::Username("alice"),
        None,
    )
    .unwrap();

    let principal = &registration.principal;
    assert!(principal.verified);
    assert_eq!(principal.assigned_profile_id, Some(registration.profile.id));
    assert_eq!(principal.source_field.as_deref(), Some("username"));
    assert!(registration.email.is_none() && registration.phone.is_none());
}

/// An email signup creates the contact row and links the principal to it;
/// both stay unverified until the address is proven. The principal holds the
/// resolution key, the contact the spelling mail goes to.
#[test]
fn email_signup_links_its_contact_row() {
    let registration = NewRegistration::new(
        Profile::new(None::<String>),
        SignupIdentifier::Email {
            key: "annsmith@sid.example.com",
            address: "Ann.Smith+work@sid.example.com",
            revision: 7,
        },
        None,
    )
    .unwrap();

    let email = registration.email.as_ref().expect("email row");
    assert_eq!(email.email, "Ann.Smith+work@sid.example.com");
    assert_eq!(registration.principal.value, "annsmith@sid.example.com");
    assert_eq!(registration.principal.email_policy_revision, Some(7));
    assert_eq!(email.profile_id, registration.profile.id);
    assert!(!email.verified);
    assert_eq!(registration.principal.source_email_id, Some(email.id));
    assert!(!registration.principal.verified);
    assert_eq!(registration.principal.assigned_profile_id, None);
}

/// A phone signup stores the E.164 digits and links the principal to them.
#[test]
fn phone_signup_links_its_contact_row() {
    let registration = NewRegistration::new(
        Profile::new(None::<String>),
        SignupIdentifier::Phone("+380501234567"),
        None,
    )
    .unwrap();

    let phone = registration.phone.as_ref().expect("phone row");
    assert_eq!(phone.e164, 380501234567);
    assert_eq!(registration.principal.source_phone_id, Some(phone.id));
    assert_eq!(registration.principal.email_policy_revision, None);
}

fn stored(mode: EnrollmentMode, domains: &[&str]) -> Option<EnrollmentPolicy> {
    let mut policy = SecurityPolicy::ce_default().enrollment;
    policy.mode = mode;
    policy.allowed_domains = domains.iter().map(|d| (*d).to_string()).collect();
    Some(policy)
}

fn gate(email: Option<&str>, invite: Option<&str>) -> EnrollmentGate {
    EnrollmentGate {
        email: email.map(str::to_string),
        invite: invite.map(|code| PresentedInvite::Code(code.into())),
        mailbox_confirmed_by: None,
    }
}

/// The invitation an admission spends, or why the gate refused.
fn invite_of(
    gate: &EnrollmentGate,
    stored: Option<EnrollmentPolicy>,
) -> core::result::Result<Option<PresentedInvite>, EnrollmentDenialReason> {
    gate.admit(stored).map(|a| a.invite.cloned())
}

/// Nothing stored is the open default; the stored mode is the one applied.
#[test]
fn gate_applies_the_stored_mode() {
    assert_eq!(invite_of(&gate(None, None), None), Ok(None));
    assert_eq!(
        invite_of(&gate(None, None), stored(EnrollmentMode::AdminOnly, &[])),
        Err(EnrollmentDenialReason::AdminOnly)
    );
    assert_eq!(
        invite_of(&gate(None, None), stored(EnrollmentMode::Open, &[])),
        Ok(None)
    );
}

/// Invite-only admits a presented invitation, by its code or by its confirmed
/// holder, and names it to spend; without one it refuses. An empty code is
/// presented all the same: the storage finds no such invite. Other modes
/// spend no invite even when a code is presented.
#[test]
fn gate_names_the_invite_to_spend_only_when_invite_only() {
    let invite_only = || stored(EnrollmentMode::InviteOnly, &[]);
    for presented in [
        PresentedInvite::Code("ABCD1234".into()),
        PresentedInvite::Code(String::new()),
        PresentedInvite::ConfirmedHolder(InviteId::generate()),
    ] {
        let gate = EnrollmentGate {
            email: None,
            invite: Some(presented.clone()),
            mailbox_confirmed_by: None,
        };
        assert_eq!(invite_of(&gate, invite_only()), Ok(Some(presented)));
    }
    assert_eq!(
        invite_of(&gate(None, None), invite_only()),
        Err(EnrollmentDenialReason::InviteRequired)
    );
    assert_eq!(
        invite_of(
            &gate(None, Some("ABCD1234")),
            stored(EnrollmentMode::Open, &[])
        ),
        Ok(None)
    );
}

/// Domain-restricted admits only an email in an allowed domain.
#[test]
fn gate_checks_the_email_domain() {
    let restricted = || stored(EnrollmentMode::DomainRestricted, &["acme.example"]);
    assert_eq!(
        invite_of(&gate(Some("a@acme.example"), None), restricted()),
        Ok(None)
    );
    assert!(matches!(
        invite_of(&gate(Some("a@other.example"), None), restricted()),
        Err(EnrollmentDenialReason::DomainNotAllowed { .. })
    ));
    assert_eq!(
        invite_of(&gate(None, None), restricted()),
        Err(EnrollmentDenialReason::EmailRequired)
    );
}

/// Regression: an invited account was recorded as a self-signup, and the
/// tracking decision came from another snapshot than the admission. The
/// source follows the admitting policy: by the invite spent, by itself, or
/// none when the policy does not track. An outside identity keeps the
/// authority it came from whatever invitation it spent. Regression: the
/// source held the invite's bearer code.
#[test]
fn admission_records_the_source_its_policy_decides() {
    use super::super::{Origin, RegistrationSourceType};
    let invite_only = stored(EnrollmentMode::InviteOnly, &[]);
    let invited = gate(None, Some(" abcd1234 "));
    let invite = InviteId::generate();
    let admission = invited.admit(invite_only.clone()).unwrap();
    let source = admission.source(None, Some(invite)).unwrap();
    assert_eq!(source.source_type, RegistrationSourceType::Invite);
    assert_eq!(source.source_id, format!("invite:{invite}"));
    let outside = RegistrationSource::federation(Origin::Personal);
    assert_eq!(
        admission.source(Some(&outside), Some(invite)),
        Some(outside.clone())
    );

    let open = gate(None, None);
    let open = open.admit(None).unwrap().source(None, None).unwrap();
    assert_eq!(open.source_type, RegistrationSourceType::SelfSignup);

    let mut untracked = invite_only.unwrap();
    untracked.track_source = false;
    let untracked = invited.admit(Some(untracked)).unwrap();
    assert_eq!(untracked.source(None, Some(invite)), None);
    assert_eq!(untracked.source(Some(&outside), None), None);
}

/// A confirmed email signup writes its principal and contact verified at the
/// time its code was accepted, which the contact keeps as code evidence: not
/// the account's creation time, which a later passkey step sets. A username
/// or phone signup has no confirmed address and is refused, so a
/// confirmation never marks a contact it did not deliver to.
#[test]
fn only_an_email_signup_is_written_confirmed() {
    let profile = Profile::new(None::<String>);
    let accepted_at = profile.created_at - jiff::SignedDuration::from_mins(7);
    let confirmed = NewRegistration::new(
        profile,
        SignupIdentifier::Email {
            key: "kim@sid.example.com",
            address: "Kim@sid.example.com",
            revision: 1,
        },
        None,
    )
    .unwrap()
    .with_confirmed_email(accepted_at)
    .unwrap();
    assert!(confirmed.principal.verified);
    assert_eq!(confirmed.principal.verified_at, Some(accepted_at));
    let email = confirmed.email.as_ref().unwrap();
    assert!(email.verified);
    assert_eq!(email.verified_at, Some(accepted_at));
    assert_eq!(email.code_confirmed_at, Some(accepted_at));

    // An unconfirmed signup's contact carries no code evidence.
    let plain = NewRegistration::new(
        Profile::new(None::<String>),
        SignupIdentifier::Email {
            key: "kim@sid.example.com",
            address: "Kim@sid.example.com",
            revision: 1,
        },
        None,
    )
    .unwrap();
    assert_eq!(plain.email.as_ref().unwrap().code_confirmed_at, None);

    for identifier in [
        SignupIdentifier::Username("kim"),
        SignupIdentifier::Phone("+380501234567"),
    ] {
        assert!(
            NewRegistration::new(Profile::new(None::<String>), identifier, None)
                .unwrap()
                .with_confirmed_email(accepted_at)
                .is_err()
        );
    }
}

/// The first passkey's user handle is carried for the store to write with
/// the account; an account registered without one carries none.
#[test]
fn a_registration_carries_its_first_passkeys_user_handle() {
    let plain = NewRegistration::new(
        Profile::new(Some("kim")),
        SignupIdentifier::Username("kim"),
        None,
    )
    .unwrap();
    assert_eq!(plain.webauthn_user_handle, None);
    let handle = WebAuthnUserHandle([7; 16]);
    let with = plain.with_webauthn_user_handle("sid.example.com", handle);
    assert_eq!(
        with.webauthn_user_handle,
        Some(NewUserHandle {
            rp_id: "sid.example.com".into(),
            handle,
        })
    );
}

/// A malformed phone number is refused instead of being stored as a zero.
#[test]
fn invalid_signup_identifier_is_refused() {
    for value in ["not-a-number", "+0"] {
        assert!(
            NewRegistration::new(
                Profile::new(None::<String>),
                SignupIdentifier::Phone(value),
                None
            )
            .is_err(),
            "{value}"
        );
    }
}
