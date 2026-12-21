use super::*;

/// A source without an evidence owner presents a value from the approved
/// snapshot, but neither a verification nor a value asked with its
/// verification, which only the source's signed statement answers: a
/// required one refuses the entry before anything is allocated, an optional
/// one is not offered or presented bare. A source whose evidence owner signs
/// that statement presents both. Bug prevented: a site requiring a verified
/// email receiving a self-declared one, or a source that can sign the
/// confirmation refusing it.
#[test]
fn a_verification_is_presented_only_by_a_source_that_signs_it() {
    use sid_core::models::consent::ClaimType;
    let value = ClaimRequest::optional("email", ClaimType::Data);
    let alone = ClaimRequest::optional("email", ClaimType::Attestation);
    let verified_value = ClaimRequest::optional("email", ClaimType::Data).verified();
    assert!(provable(&value, false));
    assert!(!provable(&alone, false));
    assert!(!provable(&verified_value, false));
    for request in [&value, &alone, &verified_value] {
        assert!(provable(request, true));
    }
    assert!(!verifies(&value));
    assert!(verifies(&alone) && verifies(&verified_value));
}

/// The holder's standing refusal of an optional verification is told to
/// the site as declined on a direct entry, as the source tells it on a
/// coordinated one; a verification never decided is not, and a required
/// one is refused before anything. Bug prevented: a repeat entry reporting
/// a declined verification as merely missing.
#[test]
fn a_standing_refusal_of_a_verification_is_declined() {
    use sid_core::models::ProfileId;
    use sid_core::models::consent::{ClaimGrant, ClaimType, ConsentMode, ConsentRecord};
    let mut consent = ConsentRecord::new(ProfileId::generate(), "site");
    consent.status = sid_core::models::consent::ConsentStatus::Active;
    let mut refused = ClaimGrant::new(
        consent.id,
        "email",
        ClaimType::Attestation,
        ConsentMode::Static,
    );
    refused.revoked_at = Some(jiff::Timestamp::now());
    consent.grants.push(refused);
    let optional = ClaimRequest::optional("email", ClaimType::Attestation);

    for verifiable in [false, true] {
        let told = OAuth::site_disclosure(
            Some(&consent),
            "site",
            std::slice::from_ref(&optional),
            verifiable,
        )
        .unwrap()
        .unwrap();
        assert_eq!(told.declined, ["email"]);
        assert!(told.presented.is_empty() && told.verified.is_empty());

        let undecided =
            OAuth::site_disclosure(None, "site", std::slice::from_ref(&optional), verifiable)
                .unwrap()
                .unwrap();
        assert!(undecided.declined.is_empty());
    }

    let required = ClaimRequest::required("email", ClaimType::Attestation);
    assert!(OAuth::site_disclosure(Some(&consent), "site", &[required], false).is_err());
}

/// From a source that signs confirmations, an approved verification is
/// presented and named as verified; a required one refused by the holder
/// still refuses the entry. Bug prevented: a confirmation the holder
/// approved left out of the presentation, or presented without its
/// statement.
#[test]
fn an_approved_verification_is_presented_as_verified() {
    use sid_core::models::ProfileId;
    use sid_core::models::consent::{
        ClaimGrant, ClaimType, ConsentMode, ConsentRecord, DisclosedValue,
    };
    let mut consent = ConsentRecord::new(ProfileId::generate(), "site");
    consent.status = sid_core::models::consent::ConsentStatus::Active;
    let mut approved = ClaimGrant::new(
        consent.id,
        "email",
        ClaimType::Attestation,
        ConsentMode::Static,
    );
    approved.disclosed = Some(DisclosedValue {
        value: "true".into(),
        verified: Some(true),
    });
    consent.grants.push(approved);
    let required = ClaimRequest::required("email", ClaimType::Attestation);

    let presented = OAuth::site_disclosure(
        Some(&consent),
        "site",
        std::slice::from_ref(&required),
        true,
    )
    .unwrap()
    .unwrap();
    assert_eq!(presented.verified, ["email"]);
    assert_eq!(presented.presented.len(), 1);

    consent.grants[0].revoked_at = Some(jiff::Timestamp::now());
    assert!(OAuth::site_disclosure(Some(&consent), "site", &[required], true).is_err());
}

/// A grant of a value approved unverified does not stand for a request that
/// now requires its verification, optional or required: the holder is asked
/// again, and a verified value now held can be shared; a grant of a verified
/// value stands. Bug prevented: a client that tightened its registration to
/// require a verified email keeping the unverified one approved before,
/// with no review even once the holder's address is verified.
#[test]
fn an_unverified_grant_does_not_stand_for_a_verified_request() {
    use sid_core::models::ProfileId;
    use sid_core::models::consent::{
        ClaimGrant, ClaimType, ConsentMode, ConsentRecord, DisclosedValue,
    };
    let mut consent = ConsentRecord::new(ProfileId::generate(), "client");
    consent.status = sid_core::models::consent::ConsentStatus::Active;
    let mut grant = ClaimGrant::new(consent.id, "email", ClaimType::Data, ConsentMode::Static);
    grant.disclosed = Some(DisclosedValue {
        value: "alice@sid.example.com".into(),
        verified: Some(false),
    });
    consent.grants.push(grant);
    let verified_request = |optional| {
        if optional {
            ClaimRequest::optional("email", ClaimType::Data).verified()
        } else {
            ClaimRequest::required("email", ClaimType::Data).verified()
        }
    };
    for asker in [Asker::Client, Asker::Site] {
        for optional in [true, false] {
            assert!(matches!(
                standing(Some(&consent), &verified_request(optional), asker),
                GrantStanding::Undecided
            ));
        }
        assert!(matches!(
            standing(
                Some(&consent),
                &ClaimRequest::optional("email", ClaimType::Data),
                asker
            ),
            GrantStanding::Approved(_)
        ));
    }
    consent.grants[0].disclosed.as_mut().unwrap().verified = Some(true);
    // A client's request takes the verified value as its flag.
    assert!(matches!(
        standing(Some(&consent), &verified_request(true), Asker::Client),
        GrantStanding::Approved(_)
    ));
    // A site's signed request presents the verification as the source's
    // evidence: a verified address approved bare is no consent to present
    // it, optional or required, until the holder approves that form. Bug
    // prevented: the review skipped and the source left with no approved
    // confirmation to present.
    for optional in [true, false] {
        assert!(matches!(
            standing(Some(&consent), &verified_request(optional), Asker::Site),
            GrantStanding::Undecided
        ));
    }
    consent.grants[0].requires_verification = true;
    assert!(matches!(
        standing(Some(&consent), &verified_request(true), Asker::Site),
        GrantStanding::Approved(_)
    ));
}

/// Canonical SID ACR URNs and plain names each name their level.
#[test]
fn requested_acr_reads_urns_and_names() {
    for (value, level) in [
        ("urn:sid:acr:basic", AuthLevel::Basic),
        ("urn:sid:acr:standard", AuthLevel::Standard),
        ("urn:sid:acr:elevated", AuthLevel::Elevated),
        ("urn:sid:acr:critical", AuthLevel::Critical),
        ("basic", AuthLevel::Basic),
        ("standard", AuthLevel::Standard),
        ("elevated", AuthLevel::Elevated),
        ("critical", AuthLevel::Critical),
    ] {
        assert_eq!(requested_acr(value), Some(level), "{value}");
    }
}

/// Of several values the strictest is asked for; unknown ones are ignored,
/// and none known asks for nothing.
#[test]
fn requested_acr_takes_the_highest_known() {
    assert_eq!(
        requested_acr("urn:sid:acr:basic urn:sid:acr:elevated"),
        Some(AuthLevel::Elevated)
    );
    assert_eq!(
        requested_acr("urn:unknown:foo standard urn:other:bar"),
        Some(AuthLevel::Standard)
    );
    assert_eq!(requested_acr("urn:unknown:foo"), None);
    assert_eq!(requested_acr(""), None);
}

/// A kept request is continued exactly as it arrived: the typed request it
/// gives back names the same client, redirect, state and issuer, with no
/// `request_uri` of its own.
#[test]
fn kept_request_continues_as_it_arrived() {
    let asked = OAuth2AuthorizeRequest {
        client_id: "app".to_string(),
        redirect_uri: "https://app.sid.example.com/cb".to_string(),
        response_type: "code".to_string(),
        state: Some("xyz".to_string()),
        issuer_handle: "acme".to_string(),
        request_uri: Some(format!("{REQUEST_URI_PREFIX}ref")),
        ..Default::default()
    };
    let pending = PendingAuthorization::arrived(asked);
    let again = pending.request();
    assert_eq!(again.client_id, "app");
    assert_eq!(again.redirect_uri, "https://app.sid.example.com/cb");
    assert_eq!(again.state.as_deref(), Some("xyz"));
    assert_eq!(again.issuer_handle, "acme");
    assert!(again.request_uri.is_none());
    assert!(!pending.account_offered);
}

/// What a kept request asks of the sign-in, counted from its arrival as the
/// authorization counts it: `prompt=login` an authentication since arrival,
/// `max_age` what is left of it, the stricter of both when both are asked,
/// and the highest known level of `acr_values`. A request asking nothing
/// asks nothing. Bug prevented: an upstream issuer asked for nothing reuses
/// an authentication the authorization then refuses, and the user loops
/// between the sign-in page and the issuer.
#[test]
fn a_kept_request_states_what_it_asks_of_the_sign_in() {
    let arrived = |prompt: Option<&str>, max_age: Option<u32>, acr: Option<&str>| {
        PendingAuthorization::arrived(OAuth2AuthorizeRequest {
            client_id: "app".to_string(),
            redirect_uri: "https://app.sid.example.com/cb".to_string(),
            response_type: "code".to_string(),
            issuer_handle: "acme".to_string(),
            prompt: prompt.map(String::from),
            max_age,
            acr_values: acr.map(String::from),
            ..Default::default()
        })
    };
    let later = |pending: &PendingAuthorization, seconds: i64| {
        pending.sign_in_requirements(pending.arrived_at + jiff::SignedDuration::from_secs(seconds))
    };
    let none = arrived(None, None, None);
    assert_eq!(later(&none, 5), SignInRequirements::default());

    let login = arrived(Some("login consent"), None, None);
    assert_eq!(
        later(&login, 30).max_age,
        Some(std::time::Duration::from_secs(30))
    );

    let aged = arrived(None, Some(300), None);
    assert_eq!(
        later(&aged, 100).max_age,
        Some(std::time::Duration::from_secs(200))
    );
    assert_eq!(later(&aged, 400).max_age, Some(std::time::Duration::ZERO));

    let both = arrived(Some("login"), Some(300), None);
    assert_eq!(
        later(&both, 100).max_age,
        Some(std::time::Duration::from_secs(100))
    );

    let leveled = arrived(None, None, Some("unknown urn:sid:acr:standard"));
    assert_eq!(
        later(&leveled, 0).acr,
        requested_acr("urn:sid:acr:standard")
    );
    assert!(later(&leveled, 0).acr.is_some());
}
