// SPDX-License-Identifier: AGPL-3.0-only
//! The user directory query contract, run against every backend: the filter
//! is applied before pagination over the whole directory, the total counts
//! every match, a user appears once however many of its values match, a
//! comparison follows the attribute's case rule, a missing value matches no
//! comparison, and retired profiles are never listed.

use jiff::Timestamp;
use sid_core::models::profile_email::EmailLabel;
use sid_core::models::{
    DirectoryAttribute as Attr, DirectoryFilter as F, DirectoryLogins, DirectoryOperator as Op,
    DirectoryQuery, DirectoryRights, DirectorySource, DirectoryUserWrite, DirectoryWriteMode,
    OrgId, Principal, PrincipalType, Profile, ProfileEmail, ProfileEmailId, ProfileMetadata,
    ProfileStatus, ProvisioningConnector, ProvisioningConnectorId, ProvisioningDirection,
};
use sid_plugin::storage::StorageBackend;

use super::test_audit;

/// A domain of this run only, so its corporate logins match nothing else in
/// a shared database.
fn domain() -> String {
    format!("dq-{}.example.com", uuid::Uuid::now_v7().simple())
}

/// A directory user of `domain` with login `user_name`, the given emails and
/// metadata.
async fn add_user(
    backend: &dyn StorageBackend,
    domain: &str,
    user_name: &str,
    emails: &[&str],
    metadata: &[(&str, &str)],
) -> Profile {
    try_add_user(backend, domain, user_name, emails, metadata, None)
        .await
        .expect("a directory user is written")
}

/// A provisioning source of this run.
async fn add_source(backend: &dyn StorageBackend) -> ProvisioningConnectorId {
    let connector =
        ProvisioningConnector::new(OrgId::generate(), ProvisioningDirection::Inbound, "source");
    backend
        .create_provisioning_connector(&connector, test_audit())
        .await
        .expect("a provisioning source is stored");
    connector.id
}

/// [`add_user`], created by `source` under its own identifier when given.
async fn try_add_user(
    backend: &dyn StorageBackend,
    domain: &str,
    user_name: &str,
    emails: &[&str],
    metadata: &[(&str, &str)],
    source: Option<(ProvisioningConnectorId, Option<&str>)>,
) -> sid_core::Result<Profile> {
    let mut profile = Profile::new(None::<String>);
    profile.given_name = Some(format!("Given {user_name}"));
    let id = profile.id;
    let mut write = DirectoryUserWrite::new(DirectoryWriteMode::Create, profile.clone());
    if let Some((connector, external_id)) = source {
        write = write.by_source(connector, external_id.map(str::to_owned));
    }
    write.bind.push(Principal::new(
        profile.id,
        PrincipalType::Username,
        format!("{user_name}#{domain}"),
    ));
    let now = Timestamp::now();
    for (i, email) in emails.iter().enumerate() {
        write.add_emails.push(ProfileEmail {
            id: ProfileEmailId::new(),
            profile_id: profile.id,
            email: (*email).to_string(),
            label: EmailLabel::Work,
            custom_label: None,
            is_primary: i == 0,
            verified: false,
            verified_at: None,
            code_confirmed_at: None,
            created_at: now,
            updated_at: now,
        });
    }
    for (key, value) in metadata {
        write.set_metadata.push(ProfileMetadata::new(
            profile.id,
            *key,
            serde_json::Value::String((*value).to_string()),
        ));
    }
    backend.write_directory_user(&write, test_audit()).await?;
    // As stored, at the revision a later update must name.
    Ok(backend.get_profile(id).await.unwrap().expect("written"))
}

/// `filter` over this run's users only: a shared database holds other runs'
/// users, and only this run's have a login of its unique domain.
fn query(domain: &str, filter: F, offset: u64, limit: u64) -> DirectoryQuery {
    DirectoryQuery {
        logins: DirectoryLogins::Qualified {
            domain: domain.to_string(),
        },
        filter: Some(F::And(
            Box::new(F::Present(Attr::UserName)),
            Box::new(filter),
        )),
        offset,
        limit,
        source: None,
    }
}

/// [`query`] as the provisioning source `connector` asks it.
fn query_as(connector: ProvisioningConnectorId, domain: &str, filter: F) -> DirectoryQuery {
    DirectoryQuery {
        source: Some(connector),
        ..query(domain, filter, 0, 10)
    }
}

fn compare(attribute: Attr, operator: Op, value: &str) -> F {
    F::Compare {
        attribute,
        operator,
        value: value.to_string(),
    }
}

/// The userNames of a page, in its order.
async fn names(backend: &dyn StorageBackend, q: &DirectoryQuery) -> (u64, Vec<String>) {
    let page = backend
        .query_directory(q)
        .await
        .expect("the directory answers");
    let names = page
        .users
        .iter()
        .map(|user| {
            user.principals
                .iter()
                .find(|p| p.principal_type == PrincipalType::Username)
                .and_then(|p| q.logins.user_name(&p.value))
                .expect("a user of this directory has its login")
                .to_string()
        })
        .collect();
    (page.total, names)
}

/// The directory of an organization without a proven domain has local
/// logins: the whole username is the userName, compared as any userName is,
/// and a login qualified by a domain is no userName of it. Bug prevented: a
/// directory that could name its users only under a domain, so an
/// installation without one either had none or borrowed its address.
pub async fn test_directory_local_logins(backend: &dyn StorageBackend) {
    // A name of this run only: local logins share the installation.
    let name = format!("Local.{}", uuid::Uuid::now_v7().simple());
    let mut local = Profile::new(None::<String>);
    local.given_name = Some("Local".into());
    let mut write = DirectoryUserWrite::new(DirectoryWriteMode::Create, local.clone());
    write.bind.push(Principal::new(
        local.id,
        PrincipalType::Username,
        name.clone(),
    ));
    backend
        .write_directory_user(&write, test_audit())
        .await
        .unwrap();
    add_user(backend, &domain(), &name, &[], &[]).await;

    let found = async |operator: Op, value: &str| {
        let q = DirectoryQuery {
            logins: DirectoryLogins::Local,
            filter: Some(compare(Attr::UserName, operator, value)),
            offset: 0,
            limit: 10,
            source: None,
        };
        names(backend, &q).await
    };
    for (operator, value) in [
        (Op::Eq, name.to_uppercase()),
        (Op::StartsWith, name.to_lowercase()),
        (Op::EndsWith, name["Local.".len()..].to_owned()),
    ] {
        assert_eq!(
            found(operator, &value).await,
            (1, vec![name.clone()]),
            "{operator:?}"
        );
    }
    assert_eq!(found(Op::Contains, "#").await, (0, vec![]));
}

/// The profiles a directory must hold before the user that
/// [`test_directory_finds_a_user_beyond_ten_thousand`] looks for.
pub const DIRECTORY_BEYOND: u64 = 10_001;

/// A user created after more than ten thousand others is found by its
/// userName: the whole directory is filtered, not a bounded prefix of it.
/// The harness seeds the [`DIRECTORY_BEYOND`] profiles first, in bulk: only
/// their number matters here.
pub async fn test_directory_finds_a_user_beyond_ten_thousand(backend: &dyn StorageBackend) {
    let existing = backend.count_profiles().await.unwrap();
    assert!(
        existing >= DIRECTORY_BEYOND,
        "the harness seeded {existing} profiles, not {DIRECTORY_BEYOND}"
    );
    let domain = domain();
    add_user(backend, &domain, "late.arrival", &[], &[]).await;

    let (total, found) = names(
        backend,
        &query(
            &domain,
            compare(Attr::UserName, Op::Eq, "late.arrival"),
            0,
            100,
        ),
    )
    .await;
    assert_eq!(found, vec!["late.arrival"]);
    assert_eq!(total, 1);
}

/// The filter is applied before the page: offset and limit count matches
/// only, the total counts all of them on every page (a last, an empty and a
/// total-only one), and a user with several matching emails appears once.
pub async fn test_directory_filters_before_pagination(backend: &dyn StorageBackend) {
    let domain = domain();
    for name in ["ann", "bob", "cid"] {
        add_user(
            backend,
            &domain,
            name,
            &[
                &format!("{name}@{domain}"),
                &format!("{name}.alias@{domain}"),
            ],
            &[],
        )
        .await;
    }
    add_user(backend, &domain, "zed", &["zed@elsewhere.example.com"], &[]).await;
    let by_domain = compare(Attr::Email, Op::EndsWith, &format!("@{domain}"));

    let (total, all) = names(backend, &query(&domain, by_domain.clone(), 0, 10)).await;
    assert_eq!(
        all,
        vec!["ann", "bob", "cid"],
        "once each, in creation order"
    );
    assert_eq!(total, 3);
    let (total, last) = names(backend, &query(&domain, by_domain.clone(), 2, 2)).await;
    assert_eq!((total, last), (3, vec!["cid".to_string()]));
    let (total, empty) = names(backend, &query(&domain, by_domain.clone(), 5, 2)).await;
    assert_eq!((total, empty.len()), (3, 0));
    let (total, none) = names(backend, &query(&domain, by_domain, 0, 0)).await;
    assert_eq!((total, none.len()), (3, 0), "a total-only page");
}

/// Comparisons follow RFC 7644 §3.4.2.2 and RFC 7643 §4.1.1: userName and
/// emails compare case-insensitively, externalId case-exactly; contains,
/// starts-with, ends-with and ordering; `and`/`or`/`not`; a missing value
/// matches no comparison, so `not` of it matches; presence needs a value;
/// a value is data, never SQL.
pub async fn test_directory_comparison_semantics(backend: &dyn StorageBackend) {
    let domain = domain();
    let source = add_source(backend).await;
    try_add_user(
        backend,
        &domain,
        "Alice.Smith",
        &[&format!("Alice@{domain}")],
        &[("department", "Sales")],
        Some((source, Some("E-100"))),
    )
    .await
    .unwrap();
    try_add_user(
        backend,
        &domain,
        "bob.jones",
        &[],
        &[("title", "Engineer")],
        Some((source, Some("e-200"))),
    )
    .await
    .unwrap();
    // externalId is the asking source's own identifier of a user.
    let found = async |filter: F| names(backend, &query_as(source, &domain, filter)).await.1;

    assert_eq!(
        found(compare(Attr::UserName, Op::Eq, "alice.smith")).await,
        vec!["Alice.Smith"]
    );
    assert_eq!(
        found(compare(
            Attr::Email,
            Op::Eq,
            &format!("alice@{}", domain.to_uppercase())
        ))
        .await,
        vec!["Alice.Smith"]
    );
    assert!(
        found(compare(Attr::ExternalId, Op::Eq, "e-100"))
            .await
            .is_empty(),
        "case-exact"
    );
    assert_eq!(
        found(compare(Attr::ExternalId, Op::Eq, "E-100")).await,
        vec!["Alice.Smith"]
    );
    assert_eq!(
        found(compare(Attr::UserName, Op::Contains, "ICE.SM")).await,
        vec!["Alice.Smith"]
    );
    assert_eq!(
        found(compare(Attr::UserName, Op::StartsWith, "BOB")).await,
        vec!["bob.jones"]
    );
    assert_eq!(
        found(compare(Attr::UserName, Op::EndsWith, ".jones")).await,
        vec!["bob.jones"]
    );
    assert_eq!(
        found(compare(Attr::UserName, Op::Greater, "b")).await,
        vec!["bob.jones"]
    );
    assert_eq!(
        found(compare(Attr::UserName, Op::LessOrEqual, "alice.smith")).await,
        vec!["Alice.Smith"]
    );
    assert_eq!(
        found(F::And(
            Box::new(compare(Attr::Department, Op::Eq, "sales")),
            Box::new(compare(Attr::UserName, Op::StartsWith, "a")),
        ))
        .await,
        vec!["Alice.Smith"]
    );
    assert_eq!(
        found(F::Or(
            Box::new(compare(Attr::Title, Op::Eq, "engineer")),
            Box::new(compare(Attr::Department, Op::Eq, "sales")),
        ))
        .await,
        vec!["Alice.Smith", "bob.jones"]
    );
    // bob has no department: no comparison of it matches, its negation does.
    assert!(
        found(compare(Attr::Department, Op::Ne, "sales"))
            .await
            .is_empty()
    );
    assert_eq!(
        found(F::And(
            Box::new(compare(Attr::UserName, Op::StartsWith, "")),
            Box::new(F::Not(Box::new(compare(Attr::Department, Op::Eq, "sales")))),
        ))
        .await,
        vec!["bob.jones"]
    );
    assert_eq!(found(F::Present(Attr::Title)).await, vec!["bob.jones"]);
    assert_eq!(found(F::Present(Attr::Email)).await, vec!["Alice.Smith"]);
    assert_eq!(
        found(F::Present(Attr::UserName)).await,
        vec!["Alice.Smith", "bob.jones"]
    );
    assert!(
        found(compare(Attr::UserName, Op::Eq, "x' OR '1'='1"))
            .await
            .is_empty(),
        "a value is data"
    );
}

/// A case-insensitive comparison folds case beyond ASCII (`caseExact: false`,
/// RFC 7643 §2.2): `ÉLODIE` finds `élodie` on every engine, in a login, an
/// email, the display name and an extension attribute, by every operator
/// that folds.
pub async fn test_directory_folds_unicode_case(backend: &dyn StorageBackend) {
    let domain = domain();
    add_user(
        backend,
        &domain,
        "élodie",
        &[&format!("élodie@{domain}")],
        &[("title", "Ingénieure")],
    )
    .await;
    add_user(backend, &domain, "zoé", &[], &[]).await;
    let found = async |filter: F| names(backend, &query(&domain, filter, 0, 10)).await.1;

    for filter in [
        compare(Attr::UserName, Op::Eq, "ÉLODIE"),
        compare(Attr::UserName, Op::StartsWith, "ÉL"),
        compare(Attr::Email, Op::Eq, &format!("ÉLODIE@{domain}")),
        compare(Attr::DisplayName, Op::Contains, "ÉLODIE"),
        compare(Attr::Title, Op::Eq, "INGÉNIEURE"),
    ] {
        assert_eq!(found(filter.clone()).await, vec!["élodie"], "{filter:?}");
    }
    assert_eq!(
        found(compare(Attr::UserName, Op::EndsWith, "OÉ")).await,
        vec!["zoé"]
    );

    // Simple case mapping, one code point to one, as on every engine:
    // `İ` folds to `i` (not `i` + combining dot), and a final `Σ` to `σ`
    // (not the contextual `ς`).
    add_user(backend, &domain, "İrem", &[], &[]).await;
    add_user(backend, &domain, "ΟΔΟΣ", &[], &[]).await;
    assert_eq!(
        found(compare(Attr::UserName, Op::Eq, "irem")).await,
        vec!["İrem"]
    );
    assert_eq!(
        found(compare(Attr::UserName, Op::Eq, "οδοσ")).await,
        vec!["ΟΔΟΣ"]
    );
}

/// The page carries each user's own principals, emails and metadata, and
/// `active` follows suspension.
pub async fn test_directory_users_carry_their_attributes(backend: &dyn StorageBackend) {
    let domain = domain();
    let carol = add_user(
        backend,
        &domain,
        "carol",
        &[&format!("carol@{domain}"), &format!("c@{domain}")],
        &[("title", "Lead")],
    )
    .await;
    // A phone contact with a label of its own.
    let now = Timestamp::now();
    let mut with_phone = DirectoryUserWrite::new(DirectoryWriteMode::Update, carol.clone());
    with_phone
        .add_phones
        .push(sid_core::models::profile_phone::ProfilePhone {
            id: sid_core::models::profile_phone::ProfilePhoneId::new(),
            profile_id: carol.id,
            e164: 10_000_000_000 + u64::from(uuid::Uuid::now_v7().as_fields().0),
            extension: None,
            label: sid_core::models::profile_phone::PhoneLabel::Mobile,
            custom_label: None,
            is_primary: true,
            can_receive_sms: true,
            can_receive_fax: false,
            can_receive_voice: true,
            verified: false,
            verified_at: None,
            created_at: now,
            updated_at: now,
        });
    backend
        .write_directory_user(&with_phone, test_audit())
        .await
        .unwrap();
    let dave = add_user(backend, &domain, "dave", &[], &[]).await;
    let mut suspended = dave.clone();
    suspended.status = ProfileStatus::Suspended;
    backend
        .write_directory_user(
            &DirectoryUserWrite::new(DirectoryWriteMode::Update, suspended),
            test_audit(),
        )
        .await
        .unwrap();

    let page = backend
        .query_directory(&query(&domain, F::Present(Attr::UserName), 0, 10))
        .await
        .unwrap();
    let carol_page = page
        .users
        .iter()
        .find(|u| u.profile.id == carol.id)
        .unwrap();
    assert_eq!(carol_page.emails.len(), 2);
    assert!(carol_page.emails.iter().all(|e| e.profile_id == carol.id));
    assert!(
        carol_page
            .principals
            .iter()
            .all(|p| p.profile_id == carol.id)
    );
    assert_eq!(carol_page.metadata.len(), 1);
    assert_eq!(carol_page.phones.len(), 1);
    assert_eq!(carol_page.phones[0].profile_id, carol.id);
    assert_eq!(
        carol_page.phones[0].label,
        sid_core::models::profile_phone::PhoneLabel::Mobile
    );
    let dave_page = page.users.iter().find(|u| u.profile.id == dave.id).unwrap();
    assert!(dave_page.emails.is_empty() && dave_page.metadata.is_empty());
    assert!(dave_page.phones.is_empty());

    let (_, inactive) = names(
        backend,
        &query(&domain, compare(Attr::Active, Op::Eq, "false"), 0, 10),
    )
    .await;
    assert_eq!(inactive, vec!["dave"]);
    let (_, active) = names(
        backend,
        &query(&domain, compare(Attr::Active, Op::Ne, "FALSE"), 0, 10),
    )
    .await;
    assert_eq!(active, vec!["carol"]);
    assert!(
        backend
            .query_directory(&query(
                &domain,
                compare(Attr::Active, Op::Greater, "true"),
                0,
                10
            ))
            .await
            .is_err(),
        "a boolean compares by eq or ne only"
    );
}

/// A phone contact of `profile` holding `number`.
fn phone_of(profile: &Profile, number: u64) -> sid_core::models::profile_phone::ProfilePhone {
    let now = Timestamp::now();
    sid_core::models::profile_phone::ProfilePhone {
        id: sid_core::models::profile_phone::ProfilePhoneId::new(),
        profile_id: profile.id,
        e164: number,
        extension: None,
        label: sid_core::models::profile_phone::PhoneLabel::Mobile,
        custom_label: None,
        is_primary: true,
        can_receive_sms: true,
        can_receive_fax: false,
        can_receive_voice: true,
        verified: false,
        verified_at: None,
        created_at: now,
        updated_at: now,
    }
}

/// A phone filter compares the numbers the directory serves: a user's phone
/// contacts, a number a login is made of in the spelling that login was
/// given, any other as `+` and its digits
/// (`ProfilePhone::served`). A number held as a contact only is found, a
/// user without a phone is not, and a number served in a given spelling is
/// compared in that spelling.
/// Bug prevented: the filter read phone logins only, so a user whose
/// response carried a contact-only number matched no phone filter, `pr`
/// included.
pub async fn test_directory_phone_filter_follows_the_served_numbers(backend: &dyn StorageBackend) {
    let domain = domain();
    // Numbers of this run only.
    let base = 10_000_000_000 + u64::from(uuid::Uuid::now_v7().as_fields().0) * 2;
    let (spelled, contact_only) = (base, base + 1);

    // A number a login is made of, in the spelling the directory gave.
    let erin = add_user(backend, &domain, "erin", &[], &[]).await;
    let digits = spelled.to_string();
    let spelling = format!("+{} ({}) {}", &digits[..1], &digits[1..4], &digits[4..]);
    let mut write = DirectoryUserWrite::new(DirectoryWriteMode::Update, erin.clone());
    write.bind.push(Principal::new(
        erin.id,
        PrincipalType::Phone,
        spelling.clone(),
    ));
    write.add_phones.push(phone_of(&erin, spelled));
    backend
        .write_directory_user(&write, test_audit())
        .await
        .unwrap();

    // A number held as a contact only.
    let frank = add_user(backend, &domain, "frank", &[], &[]).await;
    let mut write = DirectoryUserWrite::new(DirectoryWriteMode::Update, frank.clone());
    write.add_phones.push(phone_of(&frank, contact_only));
    backend
        .write_directory_user(&write, test_audit())
        .await
        .unwrap();

    add_user(backend, &domain, "gina", &[], &[]).await;

    // A number with an extension is served with it, as `;ext=`, whatever
    // login is made of the number: a login names the number alone.
    let hana = add_user(backend, &domain, "hana", &[], &[]).await;
    let extended = base + 2;
    let mut write = DirectoryUserWrite::new(DirectoryWriteMode::Update, hana.clone());
    write.bind.push(Principal::new(
        hana.id,
        PrincipalType::Phone,
        format!("+{extended}"),
    ));
    let mut contact = phone_of(&hana, extended);
    contact.extension = Some(7);
    write.add_phones.push(contact);
    backend
        .write_directory_user(&write, test_audit())
        .await
        .unwrap();

    let found = async |filter: F| names(backend, &query(&domain, filter, 0, 10)).await.1;
    assert_eq!(
        found(F::Present(Attr::Phone)).await,
        vec!["erin", "frank", "hana"]
    );
    assert_eq!(
        found(compare(Attr::Phone, Op::Eq, &format!("+{extended};ext=7"))).await,
        vec!["hana"]
    );
    assert_eq!(
        found(compare(Attr::Phone, Op::Eq, &format!("+{extended}"))).await,
        Vec::<String>::new()
    );
    assert_eq!(
        found(compare(Attr::Phone, Op::Eq, &format!("+{contact_only}"))).await,
        vec!["frank"]
    );
    assert_eq!(
        found(compare(
            Attr::Phone,
            Op::EndsWith,
            &contact_only.to_string()
        ))
        .await,
        vec!["frank"]
    );
    assert_eq!(
        found(compare(Attr::Phone, Op::Eq, &spelling)).await,
        vec!["erin"]
    );
    // Served in the spelling given, not as its digits.
    assert_eq!(
        found(compare(Attr::Phone, Op::Eq, &format!("+{spelled}"))).await,
        Vec::<String>::new()
    );
}

/// `active` tells whether the account can be used: an account in use or
/// provisioned is active; a suspended one, one under a hold and one being
/// closed are not, whichever of them a deactivation found it in.
pub async fn test_directory_active_follows_use(backend: &dyn StorageBackend) {
    let domain = domain();
    for (name, status) in [
        ("in-use", ProfileStatus::Active),
        ("provisioned", ProfileStatus::Provisioned),
        ("suspended", ProfileStatus::Suspended),
        ("held", ProfileStatus::LegalHold),
        ("closing", ProfileStatus::ClosureRequested),
    ] {
        let mut profile = add_user(backend, &domain, name, &[], &[]).await;
        if profile.status != status {
            profile.status = status;
            backend
                .write_directory_user(
                    &DirectoryUserWrite::new(DirectoryWriteMode::Update, profile),
                    test_audit(),
                )
                .await
                .unwrap();
        }
    }
    let (_, mut active) = names(
        backend,
        &query(&domain, compare(Attr::Active, Op::Eq, "true"), 0, 10),
    )
    .await;
    active.sort();
    assert_eq!(active, vec!["in-use", "provisioned"]);
    let (_, mut inactive) = names(
        backend,
        &query(&domain, compare(Attr::Active, Op::Eq, "false"), 0, 10),
    )
    .await;
    inactive.sort();
    assert_eq!(inactive, vec!["closing", "held", "suspended"]);
}

/// The resource carries a state of its own beside the account's. Setting it
/// is a change of the resource (its revision moves), a repeat is none, and
/// the account is left as it was either way. A user that is a managed local
/// account shows the account's lifecycle, in the page and for the filter
/// alike, whatever that state is.
pub async fn test_directory_relationship_activity(backend: &dyn StorageBackend) {
    let domain = domain();
    let user = add_user(backend, &domain, "related", &[], &[]).await;
    let resource = resource_of(backend, &user).await;
    assert!(resource.active, "a new relationship is active");
    let set = async |active: Option<bool>, status: ProfileStatus| {
        // The account as stored, in the state the write leaves it in.
        let mut account = backend.get_profile(user.id).await.unwrap().unwrap();
        account.status = status;
        let mut write =
            DirectoryUserWrite::new(DirectoryWriteMode::Update, account).through(resource.id);
        write.resource_active = active;
        backend
            .write_directory_user(&write, test_audit())
            .await
            .unwrap();
        backend
            .find_directory_user(resource.id)
            .await
            .unwrap()
            .unwrap()
    };
    // What the directory shows of the user: the page's value, and which of
    // the two `active` filters finds it.
    let shown = async || {
        let by = async |value: &str| {
            names(
                backend,
                &query(&domain, compare(Attr::Active, Op::Eq, value), 0, 10),
            )
            .await
            .1
        };
        let page = backend
            .query_directory(&query(&domain, F::Present(Attr::UserName), 0, 10))
            .await
            .unwrap();
        assert_eq!(page.users.len(), 1);
        let active = page.users[0].active;
        assert_eq!(by("true").await.len(), usize::from(active));
        assert_eq!(by("false").await.len(), usize::from(!active));
        active
    };
    assert!(shown().await);

    // A write that names no state leaves it and the revision.
    assert_eq!(set(None, user.status).await, resource);

    let ended = set(Some(false), user.status).await;
    assert!(!ended.active);
    assert_eq!(ended.revision, resource.revision + 1);
    assert!(shown().await, "a managed account shows its own lifecycle");
    let account = backend.get_profile(user.id).await.unwrap().unwrap();
    assert_eq!(account.status, user.status, "the account is not touched");
    assert_eq!(
        set(Some(false), user.status).await,
        ended,
        "a repeat changes nothing"
    );

    let restored = set(Some(true), user.status).await;
    assert!(restored.active);
    assert_eq!(restored.revision, ended.revision + 1);
    assert!(shown().await);

    // A managed account that cannot be used is not an active user.
    assert!(set(None, ProfileStatus::Suspended).await.active);
    assert!(!shown().await);
}

/// What `active` tells depends on what the user stands for. A user that is
/// a relationship with an identity signing in elsewhere shows the state of
/// the relationship alone: a block on the identity's own account does not
/// make an active relationship inactive, nor the reverse. A read, a page
/// and a filter agree.
pub async fn test_directory_relationship_activity_is_its_own(backend: &dyn StorageBackend) {
    let mut identity = Profile::new(None::<String>);
    identity.profile_type = sid_core::models::ProfileType::Federated;
    identity.status = ProfileStatus::Active;
    backend
        .create_profile(&identity, test_audit())
        .await
        .unwrap();
    let resource = resource_of(backend, &identity).await;
    // Found among a shared database's users by a value of this run only.
    let mark = uuid::Uuid::now_v7().simple().to_string();
    let write = async |status: ProfileStatus, active: Option<bool>| {
        let mut account = backend.get_profile(identity.id).await.unwrap().unwrap();
        account.status = status;
        let mut write =
            DirectoryUserWrite::new(DirectoryWriteMode::Update, account).through(resource.id);
        write.resource_active = active;
        write.set_metadata.push(ProfileMetadata::new(
            identity.id,
            "title",
            serde_json::Value::String(mark.clone()),
        ));
        backend
            .write_directory_user(&write, test_audit())
            .await
            .unwrap();
    };
    let shown = async || {
        let found = async |value: &str| {
            backend
                .query_directory(&DirectoryQuery {
                    logins: DirectoryLogins::Local,
                    filter: Some(F::And(
                        Box::new(compare(Attr::Title, Op::Eq, &mark)),
                        Box::new(compare(Attr::Active, Op::Eq, value)),
                    )),
                    offset: 0,
                    limit: 10,
                    source: None,
                })
                .await
                .unwrap()
                .users
        };
        let (active, inactive) = (found("true").await, found("false").await);
        assert_eq!(active.len() + inactive.len(), 1, "one of the two finds it");
        let page = active.first().or(inactive.first()).unwrap().active;
        assert_eq!(page, !active.is_empty(), "the page and the filter agree");
        let account = backend.get_profile(identity.id).await.unwrap().unwrap();
        let read = backend
            .find_directory_user(resource.id)
            .await
            .unwrap()
            .unwrap()
            .shows_active(&account);
        assert_eq!(read, page, "a read and the page agree");
        page
    };

    write(ProfileStatus::Active, None).await;
    assert!(shown().await);
    // The identity's own account is blocked: the relationship stays active.
    write(ProfileStatus::Suspended, None).await;
    assert!(shown().await, "an account block ended the relationship");
    // The relationship is ended while the account is in use.
    write(ProfileStatus::Active, Some(false)).await;
    assert!(!shown().await);
}

/// A replacement of a group's members states the whole set of its origin:
/// what it does not add is withdrawn by the same write, against the
/// assignments that write finds, and another origin's assignments are not
/// its to withdraw. Two replacements at once leave one of their sets.
/// Bug prevented: the withdrawals were computed from a reading made before
/// the write, so two replacements that read the same assignments left the
/// union of their sets.
pub async fn test_directory_group_replacement_is_the_origins_whole_set(
    backend: &dyn StorageBackend,
) {
    use sid_core::models::{AssignmentsOf, DirectoryGroupWrite, Group, GroupMember, ProjectId};
    backend.ensure_system_project(test_audit()).await.unwrap();
    let mut accounts = Vec::new();
    for _ in 0..3 {
        let mut account = Profile::new(None::<String>);
        account.status = ProfileStatus::Active;
        backend
            .create_profile(&account, test_audit())
            .await
            .unwrap();
        accounts.push(account.id);
    }
    let (a, b, c) = (accounts[0], accounts[1], accounts[2]);
    let source = add_source(backend).await;
    let group = Group::new(
        ProjectId::SYSTEM,
        format!("replaced_{}", uuid::Uuid::now_v7().simple()),
    );
    backend
        .write_directory_group(
            &DirectoryGroupWrite::new(DirectoryWriteMode::Create, group.clone()),
            test_audit(),
        )
        .await
        .unwrap();
    let write = |origin: Option<ProvisioningConnectorId>, members: &[_], replaces: bool| {
        let mut write = DirectoryGroupWrite::new(DirectoryWriteMode::Update, group.clone());
        write.source = origin;
        write.replaces_members = replaces;
        write.add_members = members
            .iter()
            .map(|account| GroupMember::new(group.id, *account))
            .collect();
        write
    };
    let held = async |origin: Option<ProvisioningConnectorId>| {
        let mut of_origin: Vec<_> = backend
            .list_group_assignments(AssignmentsOf::Group(group.id))
            .await
            .unwrap()
            .into_iter()
            .filter(|assignment| assignment.source == origin)
            .map(|assignment| assignment.member.profile_id)
            .collect();
        of_origin.sort();
        of_origin
    };
    let sorted = |mut accounts: Vec<_>| {
        accounts.sort();
        accounts
    };

    // The source assigns one member; the local replacements are not its.
    backend
        .write_directory_group(&write(Some(source), &[c], false), test_audit())
        .await
        .unwrap();
    backend
        .write_directory_group(&write(None, &[a, b], true), test_audit())
        .await
        .unwrap();
    assert_eq!(held(None).await, sorted(vec![a, b]));
    backend
        .write_directory_group(&write(None, &[b], true), test_audit())
        .await
        .unwrap();
    assert_eq!(held(None).await, vec![b]);
    assert_eq!(
        held(Some(source)).await,
        vec![c],
        "a replacement withdrew another origin's assignment"
    );
    // Adding without replacing withdraws nothing.
    backend
        .write_directory_group(&write(None, &[a], false), test_audit())
        .await
        .unwrap();
    assert_eq!(held(None).await, sorted(vec![a, b]));
    // An empty replacement clears the origin's assignments only.
    backend
        .write_directory_group(&write(None, &[], true), test_audit())
        .await
        .unwrap();
    assert!(held(None).await.is_empty());
    assert_eq!(held(Some(source)).await, vec![c]);

    // Two replacements at once: one of the two sets, never both.
    for round in 0..4 {
        let (only_a, only_b) = (write(None, &[a], true), write(None, &[b], true));
        let (first, second) = tokio::join!(
            backend.write_directory_group(&only_a, test_audit()),
            backend.write_directory_group(&only_b, test_audit()),
        );
        first.expect("a replacement");
        second.expect("the other replacement");
        let left = held(None).await;
        assert!(
            left == vec![a] || left == vec![b],
            "round {round}: two replacements left {left:?}"
        );
        backend
            .write_directory_group(&write(None, &[], true), test_audit())
            .await
            .unwrap();
    }
}

/// A member belongs to a group while any assignment of it stands. Each
/// inbound source owns its assignments and a local one is independent of
/// them: removing one leaves the others. A source's assignment rests on the
/// member's directory resource: while that relationship is inactive or
/// deleted it gives no membership, an independent assignment still does,
/// and reactivating the relationship makes only the assignments that still
/// exist count again.
pub async fn test_directory_membership_follows_its_grounds(backend: &dyn StorageBackend) {
    use sid_core::models::{DirectoryGroupWrite, Group, GroupMember, ProjectId};
    backend.ensure_system_project(test_audit()).await.unwrap();
    let mut identity = Profile::new(None::<String>);
    identity.profile_type = sid_core::models::ProfileType::Federated;
    identity.status = ProfileStatus::Active;
    backend
        .create_profile(&identity, test_audit())
        .await
        .unwrap();
    let resource = resource_of(backend, &identity).await;
    let (first, second) = (add_source(backend).await, add_source(backend).await);
    let group = Group::new(
        ProjectId::SYSTEM,
        format!("grounds_{}", uuid::Uuid::now_v7().simple()),
    );
    backend
        .write_directory_group(
            &DirectoryGroupWrite::new(DirectoryWriteMode::Create, group.clone()),
            test_audit(),
        )
        .await
        .unwrap();

    let assign = async |source: Option<ProvisioningConnectorId>, member: bool| {
        let mut write = DirectoryGroupWrite::new(DirectoryWriteMode::Update, group.clone());
        write.source = source;
        if member {
            write
                .add_members
                .push(GroupMember::new(group.id, identity.id));
        } else {
            write.remove_members.push(identity.id);
        }
        backend
            .write_directory_group(&write, test_audit())
            .await
            .unwrap();
    };
    let relationship = async |active: Option<bool>, delete: bool| {
        let account = backend.get_profile(identity.id).await.unwrap().unwrap();
        let mut write =
            DirectoryUserWrite::new(DirectoryWriteMode::Update, account).through(resource.id);
        write.resource_active = active;
        write.delete_resource = delete;
        backend
            .write_directory_user(&write, test_audit())
            .await
            .unwrap();
    };
    let belongs = async || {
        let listed = backend
            .list_group_members(group.id)
            .await
            .unwrap()
            .iter()
            .any(|m| m.profile_id == identity.id);
        let of_member = backend
            .list_groups_for_profile(identity.id)
            .await
            .unwrap()
            .iter()
            .any(|g| g.id == group.id);
        assert_eq!(listed, of_member, "the two reads of membership agree");
        listed
    };

    // Two sources and a local assignment: each removal leaves the others.
    assign(Some(first), true).await;
    assign(Some(first), true).await;
    assign(Some(second), true).await;
    assign(None, true).await;
    assert!(belongs().await);
    // Each assignment is on record with whose it is, read by the group and
    // by the member alike, in one order on every engine.
    let mut expected = vec![None, Some(first), Some(second)];
    expected.sort_by_key(|source| source.map(|c| c.into_uuid()));
    for of in [
        sid_core::models::AssignmentsOf::Group(group.id),
        sid_core::models::AssignmentsOf::Profile(identity.id),
    ] {
        let recorded = backend.list_group_assignments(of).await.unwrap();
        assert!(
            recorded
                .iter()
                .all(|a| a.member.group_id == group.id && a.member.profile_id == identity.id)
        );
        let sources: Vec<_> = recorded.iter().map(|a| a.source).collect();
        assert_eq!(sources, expected, "{of:?}");
    }
    assign(Some(first), false).await;
    assert!(belongs().await, "one source withdrew another's assignment");
    assign(Some(second), false).await;
    assert!(belongs().await, "the sources withdrew a local assignment");
    assign(None, false).await;
    assert!(!belongs().await, "membership outlived its last assignment");

    // A source's assignment gives nothing while its relationship is
    // inactive, and counts again when it is reactivated.
    assign(Some(first), true).await;
    assert!(belongs().await);
    relationship(Some(false), false).await;
    assert!(!belongs().await, "an inactive relationship kept its grant");
    // The assignment stays on record while it gives nothing.
    assert_eq!(
        backend
            .list_group_assignments(sid_core::models::AssignmentsOf::Group(group.id))
            .await
            .unwrap()
            .iter()
            .map(|a| a.source)
            .collect::<Vec<_>>(),
        vec![Some(first)]
    );
    relationship(Some(true), false).await;
    assert!(
        belongs().await,
        "reactivation did not restore a current grant"
    );

    // An assignment withdrawn while inactive is not restored.
    assign(Some(second), true).await;
    relationship(Some(false), false).await;
    assign(Some(first), false).await;
    assign(Some(second), false).await;
    relationship(Some(true), false).await;
    assert!(!belongs().await, "reactivation restored a withdrawn grant");

    // An independent assignment stands whatever the relationship is, and
    // a deleted relationship gives nothing.
    assign(Some(first), true).await;
    assign(None, true).await;
    relationship(Some(false), false).await;
    assert!(
        belongs().await,
        "a local assignment fell with the relationship"
    );
    assign(None, false).await;
    assert!(!belongs().await);
    relationship(Some(true), false).await;
    assert!(belongs().await);
    relationship(None, true).await;
    assert!(!belongs().await, "a deleted relationship kept its grant");
    // A source's assignment made when no live relationship is left rests
    // on nothing: it is on record and gives no membership.
    assign(Some(second), true).await;
    assert!(
        !belongs().await,
        "an assignment without a live relationship gave membership"
    );
}

/// A change of an assignment and a change of the relationship it rests on,
/// committed at the same time, leave the membership the two together give:
/// neither a member whose only assignment rests on an inactive relationship,
/// nor an assignment that stands without its membership.
pub async fn test_directory_membership_settles_under_races(backend: &dyn StorageBackend) {
    use sid_core::models::{DirectoryGroupWrite, Group, GroupMember, ProjectId};
    backend.ensure_system_project(test_audit()).await.unwrap();
    let mut identity = Profile::new(None::<String>);
    identity.profile_type = sid_core::models::ProfileType::Federated;
    identity.status = ProfileStatus::Active;
    backend
        .create_profile(&identity, test_audit())
        .await
        .unwrap();
    let resource = resource_of(backend, &identity).await;
    let source = add_source(backend).await;
    let group = Group::new(
        ProjectId::SYSTEM,
        format!("races_{}", uuid::Uuid::now_v7().simple()),
    );
    backend
        .write_directory_group(
            &DirectoryGroupWrite::new(DirectoryWriteMode::Create, group.clone()),
            test_audit(),
        )
        .await
        .unwrap();

    let assign = async |by: Option<ProvisioningConnectorId>, member: bool| {
        // The group as stored: each write names the revision it read.
        let stored = backend.get_group(group.id).await.unwrap().unwrap();
        let mut write = DirectoryGroupWrite::new(DirectoryWriteMode::Update, stored);
        write.source = by;
        if member {
            write
                .add_members
                .push(GroupMember::new(group.id, identity.id));
        } else {
            write.remove_members.push(identity.id);
        }
        backend
            .write_directory_group(&write, test_audit())
            .await
            .unwrap();
    };
    let relationship = async |active: bool| {
        let account = backend.get_profile(identity.id).await.unwrap().unwrap();
        let mut write =
            DirectoryUserWrite::new(DirectoryWriteMode::Update, account).through(resource.id);
        write.resource_active = Some(active);
        backend
            .write_directory_user(&write, test_audit())
            .await
            .unwrap();
    };
    let belongs = async || {
        backend
            .list_group_members(group.id)
            .await
            .unwrap()
            .iter()
            .any(|m| m.profile_id == identity.id)
    };

    for round in 0..24 {
        // A source assigns while its relationship is deactivated.
        tokio::join!(assign(Some(source), true), relationship(false));
        assert!(
            !belongs().await,
            "round {round}: a member rests on an inactive relationship"
        );

        // A local assignment is made while the relationship the source's
        // assignment rests on is deactivated.
        relationship(true).await;
        tokio::join!(assign(None, true), relationship(false));
        assert!(
            belongs().await,
            "round {round}: a local assignment stands without its membership"
        );
        assign(None, false).await;
        assert!(!belongs().await, "round {round}");

        // The source withdraws while its relationship is reactivated.
        tokio::join!(assign(Some(source), false), relationship(true));
        assert!(
            !belongs().await,
            "round {round}: a member outlived its withdrawn assignment"
        );

        // A local assignment and the source's are withdrawn at once, each
        // through its own entry point.
        assign(Some(source), true).await;
        backend
            .add_to_group(&GroupMember::new(group.id, identity.id), test_audit())
            .await
            .unwrap();
        assert!(belongs().await, "round {round}");
        let (local, _) = tokio::join!(
            backend.remove_from_group(group.id, identity.id, test_audit()),
            assign(Some(source), false)
        );
        local.unwrap();
        assert!(
            !belongs().await,
            "round {round}: a member outlived both of its assignments"
        );
    }
}

/// The live resource of `profile`.
async fn resource_of(
    backend: &dyn StorageBackend,
    profile: &Profile,
) -> sid_core::models::DirectoryResource {
    let found = backend.directory_users_of(&[profile.id]).await.unwrap();
    assert_eq!(found.len(), 1, "an account has one live resource");
    found[0]
}

/// Every account gets a directory resource of its own when it is created,
/// whatever path creates it: an identifier that is not the account's, found
/// by itself, and the one the directory lists the user under.
pub async fn test_directory_resource_assigned_with_the_account(backend: &dyn StorageBackend) {
    let domain = domain();
    let listed = add_user(backend, &domain, "listed", &[], &[]).await;
    let plain = Profile::new(None::<String>);
    backend.create_profile(&plain, test_audit()).await.unwrap();

    for profile in [&listed, &plain] {
        let resource = resource_of(backend, profile).await;
        assert_ne!(resource.id.0, profile.id.into_uuid());
        assert_eq!(resource.profile_id, profile.id);
        assert!(resource.is_live());
        assert_eq!(
            backend.find_directory_user(resource.id).await.unwrap(),
            Some(resource)
        );
    }
    assert_ne!(
        resource_of(backend, &listed).await.id,
        resource_of(backend, &plain).await.id
    );
    let page = backend
        .query_directory(&query(&domain, F::Present(Attr::UserName), 0, 10))
        .await
        .unwrap();
    assert_eq!(page.users.len(), 1);
    assert_eq!(page.users[0].id, resource_of(backend, &listed).await.id);
    assert_eq!(
        backend
            .find_directory_user(sid_core::models::DirectoryUserId::new())
            .await
            .unwrap(),
        None,
        "an identifier never assigned names nothing"
    );
}

/// A deletion through the resource commits with the rest of its write: the
/// resource is kept, deleted, and found by no directory read; the account
/// stays as the write left it. Nothing is written through a resource that
/// is deleted, unknown or another account's, and a repeat of the deletion is
/// not found.
pub async fn test_directory_resource_deletion(backend: &dyn StorageBackend) {
    let domain = domain();
    let kept = add_user(backend, &domain, "kept", &[], &[]).await;
    let mut gone = add_user(backend, &domain, "gone", &[], &[]).await;
    let kept_resource = resource_of(backend, &kept).await;
    let resource = resource_of(backend, &gone).await;

    // Another account's resource opens no write on this one.
    let mut stolen = gone.clone();
    stolen.given_name = Some("Stolen".into());
    let refused = backend
        .write_directory_user(
            &DirectoryUserWrite::new(DirectoryWriteMode::Update, stolen).through(kept_resource.id),
            test_audit(),
        )
        .await;
    assert!(
        matches!(refused, Err(sid_core::Error::NotFound(_))),
        "{refused:?}"
    );
    assert_eq!(backend.get_profile(gone.id).await.unwrap().unwrap(), gone);

    gone.status = ProfileStatus::Suspended;
    let mut delete =
        DirectoryUserWrite::new(DirectoryWriteMode::Update, gone.clone()).through(resource.id);
    delete.delete_resource = true;
    backend
        .write_directory_user(&delete, test_audit())
        .await
        .expect("the resource is deleted");

    let stored = backend
        .find_directory_user(resource.id)
        .await
        .unwrap()
        .expect("a deleted resource is kept");
    assert!(!stored.is_live());
    assert_eq!(stored.profile_id, gone.id);
    assert!(stored.revision > resource.revision);
    assert!(
        backend
            .directory_users_of(&[gone.id])
            .await
            .unwrap()
            .is_empty()
    );
    let account = backend.get_profile(gone.id).await.unwrap().expect("kept");
    assert_eq!(account.status, ProfileStatus::Suspended);
    let (total, listed) = names(backend, &query(&domain, F::Present(Attr::UserName), 0, 10)).await;
    assert_eq!((total, listed), (1, vec!["kept".to_string()]));

    // Through the deleted resource nothing is written: neither a change nor
    // a second deletion (the account is read again at its new revision).
    for delete_again in [false, true] {
        let mut later = account.clone();
        later.status = ProfileStatus::Active;
        let mut write =
            DirectoryUserWrite::new(DirectoryWriteMode::Update, later).through(resource.id);
        write.delete_resource = delete_again;
        let refused = backend.write_directory_user(&write, test_audit()).await;
        assert!(
            matches!(refused, Err(sid_core::Error::NotFound(_))),
            "{refused:?}"
        );
    }
    assert_eq!(
        backend.get_profile(gone.id).await.unwrap().unwrap().status,
        ProfileStatus::Suspended
    );
    assert_eq!(
        backend.find_directory_user(resource.id).await.unwrap(),
        Some(stored)
    );

    // A deletion names its resource, and a create is given none.
    let mut unnamed = DirectoryUserWrite::new(DirectoryWriteMode::Update, account.clone());
    unnamed.delete_resource = true;
    assert!(matches!(
        backend.write_directory_user(&unnamed, test_audit()).await,
        Err(sid_core::Error::Validation(_))
    ));
    let created = DirectoryUserWrite::new(DirectoryWriteMode::Create, Profile::new(None::<String>))
        .through(kept_resource.id);
    assert!(matches!(
        backend.write_directory_user(&created, test_audit()).await,
        Err(sid_core::Error::Validation(_))
    ));
}

/// Of a deletion and a change read from the same state, made at once, the
/// resource ends deleted and the change either committed before it or wrote
/// nothing: it is never applied through the deleted resource.
pub async fn test_directory_resource_deletion_races_a_change(backend: &dyn StorageBackend) {
    let domain = domain();
    let user = add_user(backend, &domain, "raced", &[], &[]).await;
    let resource = resource_of(backend, &user).await;

    let mut suspended = user.clone();
    suspended.status = ProfileStatus::Suspended;
    let mut delete =
        DirectoryUserWrite::new(DirectoryWriteMode::Update, suspended).through(resource.id);
    delete.delete_resource = true;
    let mut renamed = user.clone();
    renamed.given_name = Some("Renamed".into());
    let change = DirectoryUserWrite::new(DirectoryWriteMode::Update, renamed).through(resource.id);

    let (deleted, changed) = tokio::join!(
        backend.write_directory_user(&delete, test_audit()),
        backend.write_directory_user(&change, test_audit()),
    );
    // Both read one revision of the account: one of them wins it.
    assert!(
        deleted.is_ok() != changed.is_ok(),
        "{deleted:?} {changed:?}"
    );
    let stored = backend
        .find_directory_user(resource.id)
        .await
        .unwrap()
        .unwrap();
    let account = backend.get_profile(user.id).await.unwrap().unwrap();
    if deleted.is_ok() {
        assert!(!stored.is_live());
        assert_eq!(account.given_name, user.given_name);
        assert_eq!(account.status, ProfileStatus::Suspended);
    } else {
        assert!(stored.is_live());
        assert_eq!(account.given_name.as_deref(), Some("Renamed"));
    }
}

/// A restored account keeps the identifiers its clients know: the resources
/// it had replace the one assigned when it was created, deleted ones
/// included, a repeat changes nothing, and an identifier of another account
/// is refused.
pub async fn test_directory_resources_are_carried(backend: &dyn StorageBackend) {
    use sid_core::models::{DirectoryResource, DirectoryUserId};
    let domain = domain();
    let user = add_user(backend, &domain, "restored", &[], &[]).await;
    let other = add_user(backend, &domain, "other", &[], &[]).await;
    let assigned = resource_of(backend, &user).await;
    let carried = [
        DirectoryResource {
            id: DirectoryUserId::new(),
            profile_id: user.id,
            revision: 3,
            deleted_at: Some(Timestamp::from_second(1_700_000_000).unwrap()),
            active: true,
        },
        // The live one is carried with the state of its relationship.
        DirectoryResource {
            id: DirectoryUserId::new(),
            profile_id: user.id,
            revision: 0,
            deleted_at: None,
            active: false,
        },
    ];
    for _ in 0..2 {
        backend
            .import_directory_users(user.id, &carried, &[], test_audit())
            .await
            .expect("the account takes its resources");
    }
    assert_eq!(
        backend.find_directory_user(assigned.id).await.unwrap(),
        None
    );
    for resource in carried {
        assert_eq!(
            backend.find_directory_user(resource.id).await.unwrap(),
            Some(resource)
        );
    }
    assert_eq!(resource_of(backend, &user).await, carried[1]);
    let exported = backend.export_directory_users().await.unwrap();
    for resource in carried {
        assert!(exported.contains(&resource), "{resource:?} is exported");
    }

    // Another account's identifier, or two live resources, write nothing.
    let foreign = [resource_of(backend, &other).await];
    assert!(
        backend
            .import_directory_users(user.id, &foreign, &[], test_audit())
            .await
            .is_err()
    );
    let taken = [DirectoryResource {
        profile_id: user.id,
        ..resource_of(backend, &other).await
    }];
    assert!(matches!(
        backend
            .import_directory_users(user.id, &taken, &[], test_audit())
            .await,
        Err(sid_core::Error::Conflict(_))
    ));
    let two_live = [
        carried[1],
        DirectoryResource {
            id: DirectoryUserId::new(),
            ..carried[1]
        },
    ];
    assert!(matches!(
        backend
            .import_directory_users(user.id, &two_live, &[], test_audit())
            .await,
        Err(sid_core::Error::Validation(_))
    ));
    assert_eq!(resource_of(backend, &user).await, carried[1]);
    assert_eq!(resource_of(backend, &other).await.profile_id, other.id);
}

/// What `connector` (or nobody) is shown as the externalId of `profile`.
async fn external_id_shown(
    backend: &dyn StorageBackend,
    connector: Option<ProvisioningConnectorId>,
    domain: &str,
    profile: &Profile,
) -> Option<String> {
    let page = backend
        .query_directory(&DirectoryQuery {
            source: connector,
            ..query(domain, F::Present(Attr::UserName), 0, 10)
        })
        .await
        .unwrap();
    page.users
        .iter()
        .find(|u| u.profile.id == profile.id)
        .expect("the user is listed")
        .external_id
        .clone()
}

fn live(
    resource: sid_core::models::DirectoryUserId,
    connector: ProvisioningConnectorId,
    external_id: &str,
) -> DirectorySource {
    DirectorySource {
        resource,
        connector,
        external_id: Some(external_id.to_owned()),
        retired: false,
        created: false,
        managed: DirectoryRights::NONE,
    }
}

/// [`live`], as the source that created the resource is recorded.
fn creator(
    resource: sid_core::models::DirectoryUserId,
    connector: ProvisioningConnectorId,
    external_id: &str,
) -> DirectorySource {
    DirectorySource {
        created: true,
        ..live(resource, connector, external_id)
    }
}

/// Two sources know one resource by identifiers of their own, and the
/// account has an employee number besides: each source is shown and matches
/// only its own identifier (RFC 7643 3.1), nobody else is shown one, and the
/// employee number is neither. The correlations are carried with the
/// resources, a repeat changes nothing, and a correlation with a resource
/// that is not the account's writes nothing.
pub async fn test_directory_source_identifier_is_the_sources_own(backend: &dyn StorageBackend) {
    let domain = domain();
    let (a, b) = (add_source(backend).await, add_source(backend).await);
    let user = try_add_user(
        backend,
        &domain,
        "known-twice",
        &[],
        &[("employee_id", "EMP-7")],
        Some((a, Some("A-1"))),
    )
    .await
    .unwrap();
    let other = add_user(backend, &domain, "unknown", &[], &[]).await;
    let resource = resource_of(backend, &user).await;
    let sources = [live(resource.id, a, "A-1"), live(resource.id, b, "B-9")];
    for _ in 0..2 {
        backend
            .import_directory_users(user.id, &[resource], &sources, test_audit())
            .await
            .expect("the resource takes its sources");
    }

    for (asking, shown) in [(Some(a), Some("A-1")), (Some(b), Some("B-9")), (None, None)] {
        assert_eq!(
            external_id_shown(backend, asking, &domain, &user)
                .await
                .as_deref(),
            shown,
            "{asking:?}"
        );
        assert_eq!(
            external_id_shown(backend, asking, &domain, &other).await,
            None
        );
    }
    let found = async |asking: Option<ProvisioningConnectorId>, value: &str| {
        let q = DirectoryQuery {
            source: asking,
            ..query(&domain, compare(Attr::ExternalId, Op::Eq, value), 0, 10)
        };
        names(backend, &q).await.1
    };
    assert_eq!(found(Some(a), "A-1").await, vec!["known-twice"]);
    assert_eq!(found(Some(b), "B-9").await, vec!["known-twice"]);
    assert!(found(Some(b), "A-1").await.is_empty(), "another source's");
    assert!(found(None, "A-1").await.is_empty(), "nobody's");
    assert!(found(Some(a), "EMP-7").await.is_empty(), "employee number");
    let q = DirectoryQuery {
        source: Some(a),
        ..query(&domain, F::Present(Attr::ExternalId), 0, 10)
    };
    assert_eq!(names(backend, &q).await.1, vec!["known-twice"]);

    assert_eq!(
        backend
            .directory_sources(Some(a), &[resource.id])
            .await
            .unwrap(),
        vec![sources[0].clone()]
    );
    let mut both = backend
        .directory_sources(None, &[resource.id])
        .await
        .unwrap();
    both.sort_by_key(|s| s.external_id.clone());
    assert_eq!(both, sources);
    assert_eq!(
        backend.find_directory_source(a, "A-1").await.unwrap(),
        Some(sources[0].clone())
    );
    assert_eq!(backend.find_directory_source(b, "A-1").await.unwrap(), None);
    let exported = backend.export_directory_sources().await.unwrap();
    for source in &sources {
        assert!(exported.contains(source), "{source:?} is exported");
    }

    let foreign = [live(resource_of(backend, &other).await.id, a, "A-2")];
    assert!(matches!(
        backend
            .import_directory_users(user.id, &[resource], &foreign, test_audit())
            .await,
        Err(sid_core::Error::Validation(_))
    ));
    assert_eq!(backend.find_directory_source(a, "A-2").await.unwrap(), None);
}

/// A source names one live resource by an identifier: a second user under
/// the same identifier of the same source is a conflict and is not created.
/// Another source may use the same identifier, and a source may know several
/// users by none.
pub async fn test_directory_source_identifier_is_unique_per_source(backend: &dyn StorageBackend) {
    let domain = domain();
    let (a, b) = (add_source(backend).await, add_source(backend).await);
    let add = async |name: &str, source, id| {
        try_add_user(backend, &domain, name, &[], &[], Some((source, id))).await
    };
    add("first", a, Some("X-1")).await.unwrap();
    add("elsewhere", b, Some("X-1")).await.unwrap();
    let refused = add("second", a, Some("X-1")).await;
    assert!(
        matches!(refused, Err(sid_core::Error::Conflict(_))),
        "{refused:?}"
    );
    add("nameless", a, None).await.unwrap();
    add("nameless-too", a, None).await.unwrap();

    let (total, mut listed) =
        names(backend, &query(&domain, F::Present(Attr::UserName), 0, 10)).await;
    listed.sort();
    assert_eq!(total, 4);
    assert_eq!(
        listed,
        vec!["elsewhere", "first", "nameless", "nameless-too"]
    );
}

/// Of several users one source creates at once under one identifier, exactly
/// one is created: the others conflict and leave nothing, so the identifier
/// names one user for every later read.
pub async fn test_directory_source_identifier_races_to_one_user(backend: &dyn StorageBackend) {
    let domain = domain();
    let a = add_source(backend).await;
    for round in 0..5 {
        let identifier = format!("R-{round}");
        // Written directly, and read only once every write has ended.
        let writes: Vec<DirectoryUserWrite> = (0..8)
            .map(|i| {
                let profile = Profile::new(None::<String>);
                let login = Principal::new(
                    profile.id,
                    PrincipalType::Username,
                    format!("racer-{round}-{i}#{domain}"),
                );
                let mut write = DirectoryUserWrite::new(DirectoryWriteMode::Create, profile)
                    .by_source(a, Some(identifier.clone()));
                write.bind.push(login);
                write
            })
            .collect();
        let results = futures::future::join_all(
            writes
                .iter()
                .map(|write| backend.write_directory_user(write, test_audit())),
        )
        .await;
        let created: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
        assert_eq!(created.len(), 1, "round {round}: {results:?}");
        for refused in results.iter().filter(|r| r.is_err()) {
            assert!(
                matches!(refused, Err(sid_core::Error::Conflict(_))),
                "{refused:?}"
            );
        }
        let q = DirectoryQuery {
            source: Some(a),
            ..query(
                &domain,
                compare(Attr::ExternalId, Op::Eq, &identifier),
                0,
                10,
            )
        };
        let (total, _) = self::names(backend, &q).await;
        assert_eq!(total, 1, "round {round}: the identifier names one user");
    }
}

/// A write through a resource changes only the correlation its source
/// already has: the identifier follows the write, an identifier the source
/// gives another user is a conflict that writes nothing, and a source that
/// does not know the resource gains no correlation by writing to it.
pub async fn test_directory_source_update_never_creates(backend: &dyn StorageBackend) {
    let domain = domain();
    let (a, b) = (add_source(backend).await, add_source(backend).await);
    let user = try_add_user(backend, &domain, "moved", &[], &[], Some((a, Some("A-1"))))
        .await
        .unwrap();
    try_add_user(backend, &domain, "taken", &[], &[], Some((a, Some("A-3"))))
        .await
        .unwrap();
    let resource = resource_of(backend, &user).await;
    let update = async |source, id: Option<&str>, given: &str| {
        let mut profile = backend.get_profile(user.id).await.unwrap().unwrap();
        profile.given_name = Some(given.to_owned());
        let write = DirectoryUserWrite::new(DirectoryWriteMode::Update, profile)
            .through(resource.id)
            .by_source(source, id.map(str::to_owned));
        backend.write_directory_user(&write, test_audit()).await
    };
    let given = async || {
        let profile = backend.get_profile(user.id).await.unwrap().unwrap();
        profile.given_name
    };

    update(a, Some("A-2"), "Renamed").await.unwrap();
    assert_eq!(
        backend.find_directory_source(a, "A-2").await.unwrap(),
        Some(creator(resource.id, a, "A-2"))
    );
    assert_eq!(backend.find_directory_source(a, "A-1").await.unwrap(), None);

    let refused = update(a, Some("A-3"), "Refused").await;
    assert!(
        matches!(refused, Err(sid_core::Error::Conflict(_))),
        "{refused:?}"
    );
    assert_eq!(given().await.as_deref(), Some("Renamed"));
    assert_eq!(
        external_id_shown(backend, Some(a), &domain, &user)
            .await
            .as_deref(),
        Some("A-2")
    );

    update(b, Some("B-1"), "By another").await.unwrap();
    assert_eq!(given().await.as_deref(), Some("By another"));
    assert_eq!(backend.find_directory_source(b, "B-1").await.unwrap(), None);
    assert!(
        backend
            .directory_sources(Some(b), &[resource.id])
            .await
            .unwrap()
            .is_empty()
    );

    // The source drops its identifier and still knows the resource.
    update(a, None, "Nameless").await.unwrap();
    assert_eq!(backend.find_directory_source(a, "A-2").await.unwrap(), None);
    assert_eq!(
        backend
            .directory_sources(Some(a), &[resource.id])
            .await
            .unwrap(),
        vec![DirectorySource {
            external_id: None,
            ..creator(resource.id, a, "")
        }]
    );
}

/// A deleted resource's correlations are retired with it: kept as
/// provenance, found by no read, and their identifiers free for the source
/// to give a new user.
pub async fn test_directory_source_retired_with_the_resource(backend: &dyn StorageBackend) {
    let domain = domain();
    let a = add_source(backend).await;
    let mut user = try_add_user(backend, &domain, "left", &[], &[], Some((a, Some("A-1"))))
        .await
        .unwrap();
    let resource = resource_of(backend, &user).await;
    user.status = ProfileStatus::Suspended;
    let mut delete = DirectoryUserWrite::new(DirectoryWriteMode::Update, user)
        .through(resource.id)
        .by_source(a, Some("A-1".into()));
    delete.delete_resource = true;
    backend
        .write_directory_user(&delete, test_audit())
        .await
        .expect("the resource is deleted");

    assert_eq!(backend.find_directory_source(a, "A-1").await.unwrap(), None);
    assert!(
        backend
            .directory_sources(None, &[resource.id])
            .await
            .unwrap()
            .is_empty()
    );
    let retired = DirectorySource {
        retired: true,
        ..creator(resource.id, a, "A-1")
    };
    assert!(
        backend
            .export_directory_sources()
            .await
            .unwrap()
            .contains(&retired)
    );

    let again = try_add_user(backend, &domain, "joined", &[], &[], Some((a, Some("A-1"))))
        .await
        .expect("the identifier is free again");
    assert_eq!(
        backend.find_directory_source(a, "A-1").await.unwrap(),
        Some(creator(resource_of(backend, &again).await.id, a, "A-1"))
    );
}

/// The connector `id` as stored.
async fn connector(
    backend: &dyn StorageBackend,
    id: ProvisioningConnectorId,
) -> ProvisioningConnector {
    backend
        .get_provisioning_connector(id)
        .await
        .unwrap()
        .expect("the connector is stored")
}

/// What a connector manages is changed only by a command based on its
/// current revision, and every change moves the revision. A directory-wide
/// selection and an assignment of one user are kept apart: withdrawing the
/// user leaves the selection. An assignment makes the connector a source of
/// the user without an identifier, keeps the identifier of a source that has
/// one, and never marks it the creator. A withdrawal keeps the correlation;
/// one that finds no assignment changes nothing, the revision included. A
/// command repeated after the connector moved is stale and restores or
/// cancels nothing.
pub async fn test_directory_management_follows_the_revision(backend: &dyn StorageBackend) {
    use sid_core::models::{DirectoryRight as R, ManagementOutcome as Outcome};
    let domain = domain();
    let (a, b) = (add_source(backend).await, add_source(backend).await);
    let user = try_add_user(
        backend,
        &domain,
        "assigned",
        &[],
        &[],
        Some((a, Some("A-1"))),
    )
    .await
    .unwrap();
    let other = add_user(backend, &domain, "never-assigned", &[], &[]).await;
    let resource = resource_of(backend, &user).await.id;
    let other_resource = resource_of(backend, &other).await.id;
    let of_b = async || {
        backend
            .directory_sources(Some(b), &[resource])
            .await
            .unwrap()
    };

    // The directory-wide selection.
    let first = connector(backend, b).await;
    assert!(first.directory_rights.is_empty());
    let wide = DirectoryRights::of(&[R::EmployeeNumber]);
    assert!(
        backend
            .set_directory_rights(b, first.revision, wide, test_audit())
            .await
            .unwrap()
    );
    let selected = connector(backend, b).await;
    assert_eq!(selected.directory_rights, wide);
    assert_eq!(selected.revision, first.revision + 1);
    // The same command again names a revision the connector moved past.
    assert!(
        !backend
            .set_directory_rights(b, first.revision, DirectoryRights::NONE, test_audit())
            .await
            .unwrap()
    );
    assert_eq!(connector(backend, b).await, selected);

    // One user, assigned.
    let titles = DirectoryRights::of(&[R::Title]);
    let assign = async |revision: i64| {
        backend
            .manage_directory_user(b, revision, resource, titles, test_audit())
            .await
            .unwrap()
    };
    assert_eq!(assign(first.revision).await, Outcome::Stale);
    assert!(of_b().await.is_empty(), "a stale assignment wrote nothing");
    assert_eq!(assign(selected.revision).await, Outcome::Applied);
    let assigned = connector(backend, b).await;
    assert_eq!(assigned.revision, selected.revision + 1);
    assert_eq!(
        of_b().await,
        vec![DirectorySource {
            resource,
            connector: b,
            external_id: None,
            retired: false,
            created: false,
            managed: titles,
        }]
    );

    // A withdrawal that finds no assignment changes nothing.
    assert_eq!(
        backend
            .manage_directory_user(
                b,
                assigned.revision,
                other_resource,
                DirectoryRights::NONE,
                test_audit()
            )
            .await
            .unwrap(),
        Outcome::NothingToWithdraw
    );
    assert_eq!(connector(backend, b).await, assigned);

    // The creating source is assigned its user: its identifier and its
    // creator mark stay.
    let a_now = connector(backend, a).await;
    assert_eq!(
        backend
            .manage_directory_user(
                a,
                a_now.revision,
                resource,
                DirectoryRights::of(&[R::Name]),
                test_audit()
            )
            .await
            .unwrap(),
        Outcome::Applied
    );
    assert_eq!(
        backend.find_directory_source(a, "A-1").await.unwrap(),
        Some(DirectorySource {
            managed: DirectoryRights::of(&[R::Name]),
            ..creator(resource, a, "A-1")
        })
    );

    // Withdrawn: the correlation stays, the directory-wide selection too.
    let withdraw = async |revision: i64| {
        backend
            .manage_directory_user(b, revision, resource, DirectoryRights::NONE, test_audit())
            .await
            .unwrap()
    };
    assert_eq!(withdraw(selected.revision).await, Outcome::Stale);
    assert_eq!(of_b().await[0].managed, titles);
    assert_eq!(withdraw(assigned.revision).await, Outcome::Applied);
    let withdrawn = connector(backend, b).await;
    assert_eq!(withdrawn.revision, assigned.revision + 1);
    assert_eq!(withdrawn.directory_rights, wide);
    let kept = of_b().await;
    assert_eq!(kept.len(), 1, "the provenance stays");
    assert!(kept[0].managed.is_empty());
    // Neither the old assignment nor the old withdrawal acts again.
    assert_eq!(assign(selected.revision).await, Outcome::Stale);
    assert_eq!(withdraw(assigned.revision).await, Outcome::Stale);
    assert!(of_b().await[0].managed.is_empty());
    assert_eq!(connector(backend, b).await, withdrawn);

    // A user that is unknown or deleted is assigned to nobody.
    let unknown = sid_core::models::DirectoryUserId::new();
    let refused = backend
        .manage_directory_user(b, withdrawn.revision, unknown, titles, test_audit())
        .await;
    assert!(
        matches!(refused, Err(sid_core::Error::NotFound(_))),
        "{refused:?}"
    );
    assert_eq!(connector(backend, b).await, withdrawn);
}

/// A write a connector was authorized for commits only while what the
/// connector manages is as it was then: a selection or an assignment made
/// in between refuses the write whole.
pub async fn test_directory_management_change_fences_a_write(backend: &dyn StorageBackend) {
    use sid_core::models::{
        ActorFence, ConnectorCredentialKind, DirectoryRight as R, ProvisioningCredential,
    };
    let domain = domain();
    let a = add_source(backend).await;
    let credential =
        ProvisioningCredential::new(a, ConnectorCredentialKind::ScimBearer, "f".repeat(64));
    assert!(
        backend
            .add_provisioning_credential(&credential, test_audit())
            .await
            .unwrap()
    );
    let user = try_add_user(backend, &domain, "fenced", &[], &[], Some((a, None)))
        .await
        .unwrap();
    let resource = resource_of(backend, &user).await.id;
    // The connector as a request authenticated it.
    let authorized = connector(backend, a).await;
    let write = |given: &str, profile: &Profile| {
        let mut changed = profile.clone();
        changed.given_name = Some(given.to_owned());
        DirectoryUserWrite::new(DirectoryWriteMode::Update, changed).through(resource)
    };
    let fenced = |revision: i64| {
        test_audit().fenced_by(ActorFence::Connector {
            connector: a,
            revision,
            credential: credential.id,
        })
    };

    for change in ["selection", "assignment"] {
        let before = connector(backend, a).await;
        match change {
            "selection" => assert!(
                backend
                    .set_directory_rights(
                        a,
                        before.revision,
                        DirectoryRights::of(&[R::Name]),
                        test_audit()
                    )
                    .await
                    .unwrap()
            ),
            _ => assert_eq!(
                backend
                    .manage_directory_user(
                        a,
                        before.revision,
                        resource,
                        DirectoryRights::NONE.with(R::Title),
                        test_audit()
                    )
                    .await
                    .unwrap(),
                sid_core::models::ManagementOutcome::Applied
            ),
        }
        let stored = backend.get_profile(user.id).await.unwrap().unwrap();
        let refused = backend
            .write_directory_user(&write("Stale", &stored), fenced(before.revision))
            .await;
        assert!(
            matches!(refused, Err(sid_core::Error::Fenced(_))),
            "{change}: {refused:?}"
        );
        assert_eq!(
            backend.get_profile(user.id).await.unwrap().unwrap(),
            stored,
            "{change}: nothing was written"
        );
    }
    // Authorized again at the current revision, the write commits.
    let stored = backend.get_profile(user.id).await.unwrap().unwrap();
    let current = connector(backend, a).await;
    assert!(current.revision > authorized.revision);
    backend
        .write_directory_user(&write("Current", &stored), fenced(current.revision))
        .await
        .expect("a write at the current revision commits");
}

/// A change of what a connector manages and that connector's own write of
/// the same user, made at once, both settle: each either commits or is
/// refused by its own rule (a stale command, a fenced write). Neither fails
/// as a storage fault, whichever takes the user and the connector first.
/// Bug prevented: the management command held the connector and waited for
/// the user while the write held the user and waited for the connector, so
/// the database ended one of them as a deadlock.
pub async fn test_directory_management_and_a_write_at_once_both_settle(
    backend: &dyn StorageBackend,
) {
    use sid_core::models::{
        ActorFence, ConnectorCredentialKind, DirectoryRight as R, ManagementOutcome,
        ProvisioningCredential,
    };
    let domain = domain();
    let a = add_source(backend).await;
    let credential =
        ProvisioningCredential::new(a, ConnectorCredentialKind::ScimBearer, "e".repeat(64));
    assert!(
        backend
            .add_provisioning_credential(&credential, test_audit())
            .await
            .unwrap()
    );
    let user = try_add_user(backend, &domain, "contended", &[], &[], Some((a, None)))
        .await
        .unwrap();
    let resource = resource_of(backend, &user).await.id;

    for round in 0..48 {
        let revision = connector(backend, a).await.revision;
        let stored = backend.get_profile(user.id).await.unwrap().unwrap();
        // The command assigns or withdraws the user. The write, in the first
        // half, changes the relationship's activity, so it takes the user
        // for itself; in the second it gives the connector's correlation its
        // identifier, the row the command changes too.
        let mut write =
            DirectoryUserWrite::new(DirectoryWriteMode::Update, stored).through(resource);
        if round < 24 {
            write.resource_active = Some(round % 2 == 1);
        } else {
            write = write.by_source(a, Some(format!("contended-{round}")));
        }
        let rights = if round % 2 == 0 {
            DirectoryRights::NONE.with(R::Title)
        } else {
            DirectoryRights::NONE
        };
        let fenced = test_audit().fenced_by(ActorFence::Connector {
            connector: a,
            revision,
            credential: credential.id,
        });
        let (managed, written) = tokio::join!(
            backend.manage_directory_user(a, revision, resource, rights, test_audit()),
            backend.write_directory_user(&write, fenced),
        );
        assert!(
            matches!(
                managed,
                Ok(ManagementOutcome::Applied
                    | ManagementOutcome::Stale
                    | ManagementOutcome::NothingToWithdraw)
            ),
            "round {round}: the command ended as {managed:?}"
        );
        assert!(
            matches!(written, Ok(_) | Err(sid_core::Error::Fenced(_))),
            "round {round}: the write ended as {:?}",
            written.err()
        );
    }
}

/// Two users assigned to one connector at once by commands based on the same
/// revision: one command is applied and the other is stale, as for any two
/// commands on one revision. Neither fails as a storage fault.
/// Bug prevented: each command made the connector's correlation with its
/// user first, which holds the connector's row as a referenced key, and then
/// asked for that row exclusively: each waited for the other's reference
/// and the database ended one as a deadlock.
pub async fn test_directory_two_assignments_at_once_leave_one(backend: &dyn StorageBackend) {
    use sid_core::models::{DirectoryRight as R, ManagementOutcome};
    let domain = domain();
    let a = add_source(backend).await;
    let rights = DirectoryRights::NONE.with(R::Title);
    for round in 0..12 {
        // Two users the connector has no correlation with yet.
        let mut resources = Vec::new();
        for which in ["left", "right"] {
            let user = add_user(backend, &domain, &format!("{which}-{round}"), &[], &[]).await;
            resources.push(resource_of(backend, &user).await.id);
        }
        let revision = connector(backend, a).await.revision;
        let (left, right) = tokio::join!(
            backend.manage_directory_user(a, revision, resources[0], rights, test_audit()),
            backend.manage_directory_user(a, revision, resources[1], rights, test_audit()),
        );
        let mut outcomes = [
            left.unwrap_or_else(|e| panic!("round {round}: a command ended as {e:?}")),
            right.unwrap_or_else(|e| panic!("round {round}: a command ended as {e:?}")),
        ];
        outcomes.sort_by_key(|outcome| *outcome != ManagementOutcome::Applied);
        assert_eq!(
            outcomes,
            [ManagementOutcome::Applied, ManagementOutcome::Stale],
            "round {round}"
        );
        assert_eq!(connector(backend, a).await.revision, revision + 1);
    }
}

/// Closed and purged profiles are retired records, not directory users.
pub async fn test_directory_omits_retired_profiles(backend: &dyn StorageBackend) {
    let domain = domain();
    for (name, status) in [
        ("kept", ProfileStatus::Provisioned),
        ("closed", ProfileStatus::Closed),
        ("purged", ProfileStatus::Purged),
    ] {
        let mut profile = add_user(backend, &domain, name, &[], &[]).await;
        if status != ProfileStatus::Provisioned {
            profile.status = status;
            backend
                .write_directory_user(
                    &DirectoryUserWrite::new(DirectoryWriteMode::Update, profile),
                    test_audit(),
                )
                .await
                .unwrap();
        }
    }
    let (total, listed) = names(backend, &query(&domain, F::Present(Attr::UserName), 0, 10)).await;
    assert_eq!((total, listed), (1, vec!["kept".to_string()]));
}
