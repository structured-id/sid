use super::*;

fn test_org_ctx() -> ScimOrgContext {
    ScimOrgContext {
        logins: DirectoryLogins::Qualified {
            domain: "acme.corp".into(),
        },
        project_id: sid_core::models::ProjectId::generate(),
    }
}

fn test_create_request() -> proto::ScimCreateUserRequest {
    proto::ScimCreateUserRequest {
        external_id: "EMP-42".into(),
        user_name: "alice.smith".into(),
        name: Some(proto::ScimName {
            formatted: "Alice Smith".into(),
            given_name: "Alice".into(),
            family_name: "Smith".into(),
            ..Default::default()
        }),
        display_name: "Alice Smith".into(),
        emails: vec![proto::ScimEmail {
            value: "alice.smith@acme.com".into(),
            r#type: "work".into(),
            primary: true,
        }],
        phone_numbers: vec![proto::ScimPhoneNumber {
            value: "+1-555-0100".into(),
            r#type: "work".into(),
            primary: true,
        }],
        department: "Engineering".into(),
        title: "Senior Engineer".into(),
        active: true,
        employee_number: "701984".into(),
    }
}

fn mapped(req: &proto::ScimCreateUserRequest) -> CreateUserMapping {
    scim_create_user_to_sid(req, &test_org_ctx()).unwrap()
}

#[test]
fn test_create_user_profile_is_corporate_provisioned() {
    let mapping = mapped(&test_create_request());

    assert_eq!(mapping.profile.profile_type, ProfileType::Corporate);
    assert_eq!(mapping.profile.status, ProfileStatus::Provisioned);
    assert_eq!(mapping.profile.visibility, ProfileVisibility::Private);
    // Structured name from SCIM name object
    assert_eq!(mapping.profile.given_name.as_deref(), Some("Alice"));
    assert_eq!(mapping.profile.family_name.as_deref(), Some("Smith"));
    // Corporate profiles use profileId as DB placeholder username
    assert_eq!(
        mapping.profile.username,
        Some(mapping.profile.id.to_string())
    );
}

#[test]
fn test_create_user_corporate_login_principal() {
    let mapping = mapped(&test_create_request());

    let login = mapping
        .principals
        .iter()
        .find(|p| p.principal_type == PrincipalType::Username)
        .expect("should have corporate login principal");

    assert_eq!(login.value, "alice.smith#acme.corp");
    assert!(!login.verified); // Awaiting claim
}

/// The users of an organization that has proved no domain are provisioned
/// under local logins, served back as the same `userName`; no domain is
/// guessed, and a name that would read as qualified by one is refused.
#[test]
fn test_installation_without_a_domain_has_local_logins() {
    let org = sid_core::models::Organization::implicit_community();
    let ctx = ScimOrgContext::installation(&org);
    let mut req = test_create_request();
    let mapping = scim_create_user_to_sid(&req, &ctx).unwrap();
    let login = mapping
        .principals
        .iter()
        .find(|p| p.principal_type == PrincipalType::Username)
        .unwrap();
    assert_eq!(login.value, "alice.smith");
    let shown = sid_to_scim_user(
        DirectoryUserId::new(),
        &mapping.profile,
        &mapping.principals,
        &[],
        &[],
        &[],
        &[],
        ScimPlace {
            logins: &ctx.logins,
            base_url: "https://sid.example.com",
            external_id: None,
            active: true,
        },
    );
    assert_eq!(shown.user_name, "alice.smith");

    req.user_name = "alice#corp.sid.example.com".into();
    assert_eq!(
        scim_create_user_to_sid(&req, &ctx).err(),
        Some(MappingError::InvalidUserName(req.user_name.clone()))
    );
}

/// An installation's SCIM logins carry its organization's own proven domain
/// (the `login#domain` federated username), never a guessed or configured
/// one.
#[test]
fn test_installation_context_uses_the_organization_domain() {
    let mut org = sid_core::models::Organization::implicit_community();
    org.canonical_domain = Some("corp.sid.example.com".into());
    let ctx = ScimOrgContext::installation(&org);
    assert_eq!(ctx.logins.domain(), Some("corp.sid.example.com"));
    assert_eq!(ctx.project_id, sid_core::models::ProjectId::SYSTEM);

    let mapping = scim_create_user_to_sid(&test_create_request(), &ctx).unwrap();
    let login = mapping
        .principals
        .iter()
        .find(|p| p.principal_type == PrincipalType::Username)
        .unwrap();
    assert_eq!(login.value, "alice.smith#corp.sid.example.com");
}

#[test]
fn test_create_user_email_principal() {
    let mapping = mapped(&test_create_request());

    let email = mapping
        .principals
        .iter()
        .find(|p| p.principal_type == PrincipalType::Email)
        .expect("should have email principal");

    // The organization's login handle is its resolution key.
    assert_eq!(email.value, "alicesmith@acme.com");
    assert!(!email.verified);
    assert!(email.is_primary);
}

/// Regression: a SCIM email became the login handle exactly as sent and its
/// contact was lowercased. The principal holds the key; the contact keeps
/// the directory's spelling, which mail goes to.
#[test]
fn test_create_user_email_keeps_its_spelling() {
    let mut req = test_create_request();
    req.emails[0].value = "Alice.Smith+HR@Acme.com".into();
    let mapping = mapped(&req);
    let email = mapping
        .principals
        .iter()
        .find(|p| p.principal_type == PrincipalType::Email)
        .unwrap();
    assert_eq!(email.value, "alicesmith@acme.com");
    assert_eq!(mapping.emails[0].email, "Alice.Smith+HR@acme.com");
    // The login handle names that contact as its mailbox: sign-in mail goes
    // to the directory's spelling (it once named none, so no mail went).
    assert_eq!(email.source_email_id, Some(mapping.emails[0].id));
}

/// A malformed SCIM email is refused, not stored as a login handle.
#[test]
fn test_create_user_malformed_email_is_refused() {
    let mut req = test_create_request();
    req.emails[0].value = "alice..smith@acme.com".into();
    assert!(matches!(
        scim_create_user_to_sid(&req, &test_org_ctx()),
        Err(MappingError::InvalidEmail(..))
    ));
}

#[test]
fn test_create_user_phone_principal() {
    let mapping = mapped(&test_create_request());

    let phone = mapping
        .principals
        .iter()
        .find(|p| p.principal_type == PrincipalType::Phone)
        .expect("should have phone principal");

    assert_eq!(phone.value, "+1-555-0100");
    assert!(!phone.verified);
}

#[test]
fn test_create_user_metadata() {
    let mapping = mapped(&test_create_request());

    let keys: Vec<&str> = mapping.metadata.iter().map(|m| m.key.as_str()).collect();
    // The employee number is the account's; externalId is the asking
    // source's identifier and never account metadata.
    let employee = mapping
        .metadata
        .iter()
        .find(|m| m.key == "employee_id")
        .expect("the employee number is kept");
    assert_eq!(employee.value.as_str(), Some("701984"));
    assert!(mapping.metadata.iter().all(|m| m.value != "EMP-42"));
    assert!(keys.contains(&"department"));
    assert!(keys.contains(&"title"));
    // given_name/family_name are Profile fields, NOT metadata
    assert!(!keys.contains(&"given_name"));
    assert!(!keys.contains(&"family_name"));

    let dept = mapping
        .metadata
        .iter()
        .find(|m| m.key == "department")
        .unwrap();
    assert_eq!(dept.value.as_str(), Some("Engineering"));
}

#[test]
fn test_sid_to_scim_user_roundtrip() {
    let ctx = test_org_ctx();
    let mapping = mapped(&test_create_request());

    let resource = DirectoryUserId::new();
    let scim_user = sid_to_scim_user(
        resource,
        &mapping.profile,
        &mapping.principals,
        &mapping.emails,
        &mapping.phones,
        &mapping.metadata,
        &[],
        ScimPlace {
            logins: &ctx.logins,
            base_url: "https://sid.example.com",
            external_id: Some("EMP-42"),
            active: true,
        },
    );

    // The user is known by its resource, never by its account.
    assert_eq!(scim_user.id, resource.to_string());
    assert_ne!(scim_user.id, mapping.profile.id.to_string());
    assert_eq!(
        scim_user.meta.as_ref().unwrap().location,
        format!("https://sid.example.com/scim/v2/Users/{resource}")
    );
    assert_eq!(scim_user.user_name, "alice.smith");
    assert_eq!(scim_user.display_name, "Alice Smith");
    assert_eq!(scim_user.external_id, "EMP-42");
    assert_eq!(scim_user.employee_number, "701984");
    assert_eq!(scim_user.department, "Engineering");
    assert_eq!(scim_user.title, "Senior Engineer");
    assert!(scim_user.active);
    assert_eq!(scim_user.emails.len(), 1);
    assert_eq!(scim_user.emails[0].value, "alice.smith@acme.com");
    assert_eq!(scim_user.phone_numbers.len(), 1);
    assert!(scim_user.meta.is_some());
}

#[test]
fn test_structured_name_from_scim() {
    let req = proto::ScimCreateUserRequest {
        user_name: "bob".into(),
        name: Some(proto::ScimName {
            given_name: "Bob".into(),
            family_name: "Jones".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mapping = mapped(&req);
    assert_eq!(mapping.profile.given_name.as_deref(), Some("Bob"));
    assert_eq!(mapping.profile.family_name.as_deref(), Some("Jones"));
    // formatted_name() computes "Bob Jones"
    assert_eq!(
        mapping.profile.formatted_name().as_deref(),
        Some("Bob Jones")
    );
}

/// `active` is the directory's projection of the user, handed in by the
/// caller: the mapping never derives it from the account, whose state alone
/// does not say whether the relationship is active.
#[test]
fn test_active_is_the_projection_given() {
    let ctx = test_org_ctx();
    let mapping = mapped(&test_create_request());
    assert!(mapping.profile.status.is_in_use());

    let scim_user = sid_to_scim_user(
        DirectoryUserId::new(),
        &mapping.profile,
        &mapping.principals,
        &mapping.emails,
        &mapping.phones,
        &mapping.metadata,
        &[],
        ScimPlace {
            logins: &ctx.logins,
            base_url: "https://sid.example.com",
            external_id: None,
            active: false,
        },
    );
    assert!(!scim_user.active);
    // A source that does not know the user is shown no externalId.
    assert_eq!(scim_user.external_id, "");
}

#[test]
fn test_group_mapping() {
    let project_id = sid_core::models::ProjectId::generate();
    let req = proto::ScimCreateGroupRequest {
        display_name: "Engineering".into(),
        members: vec![],
    };
    let group = scim_create_group_to_sid(&req, project_id);
    assert_eq!(group.name, "Engineering");
    assert_eq!(group.project_id, project_id);
}

#[test]
fn test_group_to_scim_with_members() {
    let project_id = sid_core::models::ProjectId::generate();
    let group = Group::new(project_id, "Engineering");
    let member = DirectoryUserId::new();
    let members = vec![(member, "Alice Smith".to_string())];

    let scim_group = sid_to_scim_group(&group, &members, "https://sid.example.com");
    assert_eq!(scim_group.display_name, "Engineering");
    assert_eq!(scim_group.members.len(), 1);
    assert_eq!(scim_group.members[0].value, member.to_string());
    assert_eq!(scim_group.members[0].display, "Alice Smith");
    assert!(scim_group.meta.is_some());
}

// ── Multi-valued contacts ──

#[test]
fn test_create_user_produces_profile_email() {
    let mapping = mapped(&test_create_request());

    assert_eq!(mapping.emails.len(), 1);
    assert_eq!(mapping.emails[0].email, "alice.smith@acme.com"); // lowercase
    assert!(mapping.emails[0].is_primary);
    assert!(!mapping.emails[0].verified);
    assert_eq!(mapping.emails[0].label, EmailLabel::Work);
    assert_eq!(mapping.emails[0].profile_id, mapping.profile.id);
}

#[test]
fn test_create_user_produces_profile_phone() {
    let mapping = mapped(&test_create_request());

    assert_eq!(mapping.phones.len(), 1);
    assert_eq!(mapping.phones[0].e164, 15550100); // "+1-555-0100" → digits "15550100"
    assert!(mapping.phones[0].is_primary);
    assert!(!mapping.phones[0].verified);
    assert_eq!(mapping.phones[0].label, PhoneLabel::Work);
    assert!(mapping.phones[0].can_receive_sms);
}

#[test]
fn test_create_user_multiple_emails() {
    let req = proto::ScimCreateUserRequest {
        user_name: "multi".into(),
        emails: vec![
            proto::ScimEmail {
                value: "work@acme.com".into(),
                r#type: "work".into(),
                primary: true,
            },
            proto::ScimEmail {
                value: "personal@gmail.com".into(),
                r#type: "home".into(),
                primary: false,
            },
        ],
        ..Default::default()
    };
    let mapping = mapped(&req);

    assert_eq!(mapping.emails.len(), 2);
    assert_eq!(mapping.emails[0].label, EmailLabel::Work);
    assert_eq!(mapping.emails[1].label, EmailLabel::Personal); // "home" → Personal
    assert!(mapping.emails[0].is_primary);
    assert!(!mapping.emails[1].is_primary);
}

/// RFC 7643 §2.4: `primary` true appears at most once per attribute.
#[test]
fn test_create_user_two_primary_emails_refused() {
    let mut req = test_create_request();
    req.emails.push(proto::ScimEmail {
        value: "second@acme.com".into(),
        r#type: "home".into(),
        primary: true,
    });
    assert_eq!(
        scim_create_user_to_sid(&req, &test_org_ctx()).err(),
        Some(MappingError::MultiplePrimary("emails"))
    );
}

#[test]
fn test_create_user_two_primary_phones_refused() {
    let mut req = test_create_request();
    req.phone_numbers.push(proto::ScimPhoneNumber {
        value: "+15550101".into(),
        r#type: "home".into(),
        primary: true,
    });
    assert_eq!(
        scim_create_user_to_sid(&req, &test_org_ctx()).err(),
        Some(MappingError::MultiplePrimary("phoneNumbers"))
    );
}

/// A phone that is not a number is refused instead of stored as 0.
#[test]
fn test_create_user_unreadable_phone_refused() {
    let mut req = test_create_request();
    req.phone_numbers[0].value = "call reception".into();
    assert!(matches!(
        scim_create_user_to_sid(&req, &test_org_ctx()),
        Err(MappingError::InvalidPhone(_))
    ));
}

/// RFC 3966 global numbers: `tel:` prefix and visual separators are dropped.
#[test]
fn test_phone_digits() {
    assert_eq!(phone_digits("+1-555-0100"), Ok(15550100));
    assert_eq!(phone_digits("+380501234567"), Ok(380501234567));
    assert_eq!(phone_digits("12025551234"), Ok(12025551234));
    assert_eq!(phone_digits("tel:+1-201-555-0123"), Ok(12015550123));
    assert_eq!(phone_digits("+1 (201) 555.0123"), Ok(12015550123));
    assert!(phone_digits("").is_err());
    assert!(phone_digits("+1-555-CALL").is_err());
    assert!(phone_digits("+0").is_err());
}

/// A phone value carries its extension as the RFC 3966 `;ext=` parameter,
/// the form the service serves: the contact keeps it, the login is made of
/// the number alone, and any other parameter is refused, not dropped.
#[test]
fn test_phone_extension_is_kept_and_no_login_is_made_of_it() {
    let profile = ProfileId::generate();
    let now = Timestamp::now();
    let contact = phone_contact(profile, "+12025550123;ext=42", "work", false, now).unwrap();
    assert_eq!((contact.e164, contact.extension), (12025550123, Some(42)));
    assert_eq!(contact.formatted_e164(), "+12025550123;ext=42");
    assert_eq!(
        phone_login(profile, "+1 (202) 555-0123;ext=42", false).value,
        "+1 (202) 555-0123"
    );
    assert_eq!(phone_digits("tel:+1-202-555-0123;EXT=42"), Ok(12025550123));
    for refused in [
        "+12025550123;ext=",
        "+12025550123;ext=4x",
        "+12025550123;isub=1",
        "+12025550123;ext=1;ext=2",
    ] {
        assert!(
            phone_contact(profile, refused, "work", false, now).is_err(),
            "{refused}"
        );
    }
}

#[test]
fn test_scim_email_type_to_label_variants() {
    assert_eq!(scim_email_type_to_label("work"), EmailLabel::Work);
    assert_eq!(scim_email_type_to_label("home"), EmailLabel::Personal);
    assert_eq!(scim_email_type_to_label("personal"), EmailLabel::Personal);
    assert_eq!(scim_email_type_to_label("school"), EmailLabel::School);
    assert_eq!(scim_email_type_to_label("other"), EmailLabel::Other);
    assert_eq!(scim_email_type_to_label("unknown"), EmailLabel::Work); // default
}

#[test]
fn test_scim_phone_type_to_label_variants() {
    assert_eq!(scim_phone_type_to_label("work"), PhoneLabel::Work);
    assert_eq!(scim_phone_type_to_label("home"), PhoneLabel::Home);
    assert_eq!(scim_phone_type_to_label("mobile"), PhoneLabel::Mobile);
    assert_eq!(scim_phone_type_to_label("fax"), PhoneLabel::Fax);
    assert_eq!(scim_phone_type_to_label("pager"), PhoneLabel::Pager);
    assert_eq!(scim_phone_type_to_label("other"), PhoneLabel::Other);
    assert_eq!(scim_phone_type_to_label("unknown"), PhoneLabel::Work); // default
}
