use super::*;
use sid_core::models::{ProfileStatus, ProfileType};

fn test_profile() -> Profile {
    let mut p = Profile::new(Some("test"));
    p.profile_type = ProfileType::Corporate;
    p.status = ProfileStatus::Active;
    p.given_name = Some("Alice".into());
    p.family_name = Some("Smith".into());
    p
}

#[test]
fn test_replace_display_name() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "replace".into(),
        path: "displayName".into(),
        value: "Alice Jones".into(),
    }];
    let result = apply_user_patch(&mut profile, &ops).unwrap();
    assert!(result.profile_changed);
    // SCIM displayName patch maps to given_name (unstructured fallback)
    assert_eq!(profile.given_name.as_deref(), Some("Alice Jones"));
}

/// `active` is only recorded: whether it suspends an account or ends a
/// relationship is not this module's to decide, so the account's state
/// is left as it was. The last operation of a request stands.
#[test]
fn test_replace_active_is_recorded_not_applied() {
    let op = |value: &str| proto::ScimPatchOp {
        op: "replace".into(),
        path: "active".into(),
        value: value.into(),
    };
    let mut profile = test_profile();
    let result = apply_user_patch(&mut profile, &[op("false")]).unwrap();
    assert_eq!(result.active, Some(false));
    assert_eq!(profile.status, ProfileStatus::Active);

    let result = apply_user_patch(&mut profile, &[op("false"), op("true")]).unwrap();
    assert_eq!(result.active, Some(true));
    assert_eq!(profile.status, ProfileStatus::Active);

    let result = apply_user_patch(&mut profile, &[]).unwrap();
    assert_eq!(result.active, None);
}

#[test]
fn test_replace_metadata() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "replace".into(),
        path: "department".into(),
        value: "Product".into(),
    }];
    let result = apply_user_patch(&mut profile, &ops).unwrap();
    assert_eq!(result.set_metadata.len(), 1);
    assert_eq!(result.set_metadata[0].0, "department");
}

/// RFC 7644 3.5.2: operations apply in request order, each on the result
/// of the one before. An attribute replaced and then removed ends
/// absent; removed and then replaced it ends with the value; of two
/// replacements the later stands.
#[test]
fn test_metadata_operations_keep_request_order() {
    let op = |op: &str, value: &str| proto::ScimPatchOp {
        op: op.into(),
        path: "title".into(),
        value: value.into(),
    };
    let run = |ops: &[proto::ScimPatchOp]| {
        let result = apply_user_patch(&mut test_profile(), ops).unwrap();
        (result.set_metadata, result.remove_metadata)
    };
    let title = |value: &str| ("title".to_string(), serde_json::Value::String(value.into()));

    let (set, removed) = run(&[op("replace", "Y"), op("remove", "")]);
    assert!(set.is_empty(), "{set:?}");
    assert_eq!(removed, vec!["title"]);

    let (set, removed) = run(&[op("remove", ""), op("replace", "Y")]);
    assert_eq!(set, vec![title("Y")]);
    assert!(removed.is_empty(), "{removed:?}");

    let (set, removed) = run(&[op("replace", "Y"), op("replace", "Z")]);
    assert_eq!(set, vec![title("Z")]);
    assert!(removed.is_empty());
}

#[test]
fn test_immutable_id_rejected() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "replace".into(),
        path: "id".into(),
        value: "new-id".into(),
    }];
    let result = apply_user_patch(&mut profile, &ops);
    assert!(matches!(result, Err(PatchError::ImmutableAttribute(_))));
}

#[test]
fn test_add_email() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "add".into(),
        path: "emails".into(),
        value: r#"{"value":"new@acme.com","type":"work","primary":false}"#.into(),
    }];
    let result = apply_user_patch(&mut profile, &ops).unwrap();
    assert_eq!(result.add_identifiers.len(), 1);
    assert_eq!(result.add_identifiers[0].value, "new@acme.com");
    assert_eq!(result.add_identifiers[0].id_type, PrincipalType::Email);
}

#[test]
fn test_remove_email_by_filter() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "remove".into(),
        path: r#"emails[value eq "old@acme.com"]"#.into(),
        value: String::new(),
    }];
    let result = apply_user_patch(&mut profile, &ops).unwrap();
    assert_eq!(result.remove_identifier_values.len(), 1);
    assert_eq!(result.remove_identifier_values[0].1, "old@acme.com");
}

#[test]
fn test_group_patch_add_members() {
    let ops = vec![proto::ScimPatchOp {
        op: "add".into(),
        path: "members".into(),
        value: r#"[{"value":"user-id-1"},{"value":"user-id-2"}]"#.into(),
    }];
    let result = apply_group_patch(&ops).unwrap();
    assert_eq!(result.add_members.len(), 2);
    assert_eq!(result.add_members[0], "user-id-1");
}

#[test]
fn test_group_patch_remove_member() {
    let ops = vec![proto::ScimPatchOp {
        op: "remove".into(),
        path: r#"members[value eq "user-id-1"]"#.into(),
        value: String::new(),
    }];
    let result = apply_group_patch(&ops).unwrap();
    assert_eq!(result.remove_members.len(), 1);
    assert_eq!(result.remove_members[0], "user-id-1");
}

/// One PATCH applies in request order, each operation on the result of
/// the one before (RFC 7644 3.5.2): the same member added and then
/// removed is removed, removed and then added is added.
#[test]
fn test_group_patch_member_operations_keep_request_order() {
    let op = |op: &str, path: &str, value: &str| proto::ScimPatchOp {
        op: op.into(),
        path: path.into(),
        value: value.into(),
    };
    let add = |id: &str| op("add", "members", &format!(r#"[{{"value":"{id}"}}]"#));
    let remove = |id: &str| op("remove", &format!(r#"members[value eq "{id}"]"#), "");

    let result = apply_group_patch(&[add("a"), add("b"), remove("a")]).unwrap();
    assert_eq!(result.add_members, vec!["b"]);
    assert_eq!(result.remove_members, vec!["a"]);
    assert!(!result.replaces_members);

    let result = apply_group_patch(&[remove("a"), add("a")]).unwrap();
    assert_eq!(result.add_members, vec!["a"]);
    assert!(result.remove_members.is_empty());
}

/// The other member operations directory clients send: a removal that
/// lists members in a value array (a `$ref` of null included) removes
/// those and nobody else, an empty array nobody; a removal of `members`
/// with no value, and a replacement of `members`, set the caller's whole
/// list, later operations building on it.
#[test]
fn test_group_patch_lists_and_whole_set() {
    let op = |op: &str, path: &str, value: &str| proto::ScimPatchOp {
        op: op.into(),
        path: path.into(),
        value: value.into(),
    };
    let listed = apply_group_patch(&[op(
        "remove",
        "members",
        r#"[{"value":"a","$ref":null},{"value":"b"}]"#,
    )])
    .unwrap();
    assert_eq!(listed.remove_members, vec!["a", "b"]);
    assert!(!listed.replaces_members);

    let nobody = apply_group_patch(&[op("remove", "members", "[]")]).unwrap();
    assert!(nobody.remove_members.is_empty());
    assert!(!nobody.replaces_members);

    let cleared = apply_group_patch(&[
        op("add", "members", r#"[{"value":"a"}]"#),
        op("remove", "members", ""),
        op("add", "members", r#"[{"value":"b"}]"#),
    ])
    .unwrap();
    assert!(cleared.replaces_members);
    assert_eq!(cleared.add_members, vec!["b"]);

    let replaced =
        apply_group_patch(&[op("replace", "members", r#"[{"value":"a"},{"value":"b"}]"#)]).unwrap();
    assert!(replaced.replaces_members);
    assert_eq!(replaced.add_members, vec!["a", "b"]);
}

/// A malformed member value is the client's mistake and fails the
/// request: it is never read as an omitted value, which for a removal
/// would clear the whole list.
#[test]
fn test_group_patch_malformed_members_are_refused() {
    let op = |op: &str, path: &str, value: &str| proto::ScimPatchOp {
        op: op.into(),
        path: path.into(),
        value: value.into(),
    };
    for bad in [
        op("add", "members", "not json"),
        op("add", "members", r#"[{"display":"no value"}]"#),
        op("remove", "members", "{"),
        op("remove", "members", r#"[{"value":7}]"#),
        op("replace", "members", r#""a string""#),
    ] {
        assert!(
            matches!(
                apply_group_patch(std::slice::from_ref(&bad)),
                Err(PatchError::InvalidValue { .. })
            ),
            "{} {}",
            bad.op,
            bad.value
        );
    }
    assert!(matches!(
        apply_group_patch(&[op("remove", "members[value eq ]", "")]),
        Err(PatchError::InvalidPath(_))
    ));
}

// ── Enterprise Extension (RFC 7643 §4.3) ──

#[test]
fn test_replace_employee_number() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "replace".into(),
        path: "employeeNumber".into(),
        value: "E-12345".into(),
    }];
    let result = apply_user_patch(&mut profile, &ops).unwrap();
    assert_eq!(result.set_metadata.len(), 1);
    assert_eq!(result.set_metadata[0].0, "employee_id");
    assert_eq!(result.external_id, None, "not the source's identifier");
}

/// `externalId` is the asking source's identifier of the user, never an
/// attribute of the account: it sets no metadata, and an empty value
/// drops it.
#[test]
fn test_replace_external_id_is_the_sources() {
    let mut profile = test_profile();
    let op = |value: &str| proto::ScimPatchOp {
        op: "replace".into(),
        path: "externalId".into(),
        value: value.into(),
    };
    let result = apply_user_patch(&mut profile, &[op("HR-7")]).unwrap();
    assert_eq!(result.external_id, Some(Some("HR-7".into())));
    assert!(result.set_metadata.is_empty());
    let result = apply_user_patch(&mut profile, &[op("")]).unwrap();
    assert_eq!(result.external_id, Some(None));
    let untouched = apply_user_patch(&mut profile, &[]).unwrap();
    assert_eq!(untouched.external_id, None);
}

#[test]
fn test_replace_employee_number_full_urn() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "replace".into(),
        path: "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber".into(),
        value: "E-12345".into(),
    }];
    let result = apply_user_patch(&mut profile, &ops).unwrap();
    assert_eq!(result.set_metadata[0].0, "employee_id");
}

#[test]
fn test_replace_cost_center() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "replace".into(),
        path: "costCenter".into(),
        value: "CC-100".into(),
    }];
    let result = apply_user_patch(&mut profile, &ops).unwrap();
    assert_eq!(result.set_metadata[0].0, "cost_center");
}

#[test]
fn test_replace_organization() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "replace".into(),
        path: "organization".into(),
        value: "Acme Corp".into(),
    }];
    let result = apply_user_patch(&mut profile, &ops).unwrap();
    assert_eq!(result.set_metadata[0].0, "organization");
}

#[test]
fn test_replace_division() {
    let mut profile = test_profile();
    let ops = vec![proto::ScimPatchOp {
        op: "replace".into(),
        path: "division".into(),
        value: "West Region".into(),
    }];
    let result = apply_user_patch(&mut profile, &ops).unwrap();
    assert_eq!(result.set_metadata[0].0, "division");
}
