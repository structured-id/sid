// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use prost::Message;

/// An address goes on the wire as its octets and comes back as the same
/// address: IPv4 as 4 bytes, IPv6 as 16, zero addresses included, and an
/// IPv4-mapped IPv6 address stays IPv6 (RFC 4291 section 2.5.5.2).
#[test]
fn an_ip_address_round_trips_with_its_family() {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    for address in [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6("2001:db8::7".parse().unwrap()),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped()),
    ] {
        let message = sid::v1::common::IpAddress::from(address);
        let expected_len = if address.is_ipv4() { 4 } else { 16 };
        assert_eq!(message.value.len(), expected_len, "{address}");
        assert_eq!(IpAddr::try_from(&message).unwrap(), address, "{address}");
    }
    let mapped =
        sid::v1::common::IpAddress::from(IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped()));
    assert!(IpAddr::try_from(&mapped).unwrap().is_ipv6());
}

/// A value that is not 4 or 16 bytes is no address; the refusal names the
/// length only.
#[test]
fn an_ip_address_of_another_length_is_refused() {
    for length in [0, 1, 5, 15, 17] {
        let message = sid::v1::common::IpAddress {
            value: vec![7; length],
        };
        let err = core::net::IpAddr::try_from(&message).unwrap_err();
        assert_eq!(err.length(), length);
        assert_eq!(
            err.to_string(),
            format!("an IP address is 4 or 16 bytes, not {length}")
        );
    }
}

fn names(encoded: &[u8]) -> Vec<String> {
    prost_types::FileDescriptorSet::decode(encoded)
        .unwrap()
        .file
        .into_iter()
        .map(|file| file.name().to_owned())
        .collect()
}

/// The identifier messages are the ones `sid-ids-proto` owns, not a second
/// generated copy, and the embedded descriptor set still describes them.
#[test]
fn identifier_messages_are_the_shared_types() {
    let id: sid_ids_proto::BindingId = sid::v1::ids::BindingId::default();
    let _: sid_ids_proto::MachineUserId = sid::v1::ids::MachineUserId::default();
    assert!(id.value.is_empty());
    assert!(
        names(FILE_DESCRIPTOR_SET)
            .iter()
            .any(|f| f == sid_ids_proto::PROTO_PATH)
    );
}

/// The decision service's set carries its file and what it imports, and no
/// other service's file: its transcoder mounts no foreign route.
#[test]
fn forward_auth_set_has_only_its_file_and_imports() {
    let files = names(&descriptor_set_of(|name| name == FORWARD_AUTH_PROTO));
    assert!(files.iter().any(|f| f == FORWARD_AUTH_PROTO));
    assert!(files.iter().any(|f| f == "google/api/httpbody.proto"));
    assert!(files.iter().any(|f| f == "google/api/annotations.proto"));
    assert!(!files.iter().any(|f| f == "sid/v1/authn/issuer.proto"));
    assert!(!files.iter().any(|f| f == "sid/v1/authz/authz.proto"));
}

/// The identity service's set is everything but the decision service.
#[test]
fn the_rest_excludes_forward_auth() {
    let files = names(&descriptor_set_of(|name| name != FORWARD_AUTH_PROTO));
    assert!(!files.iter().any(|f| f == FORWARD_AUTH_PROTO));
    assert!(files.iter().any(|f| f == "sid/v1/authn/issuer.proto"));
}

/// Selected files are carried byte for byte: re-encoding them through
/// `prost_types` would drop what it does not model, such as the
/// `google.api.http` method options the transcoder mounts routes from.
#[test]
fn files_keep_their_options() {
    fn raw_files(set: &[u8]) -> Vec<Vec<u8>> {
        let mut buf = set;
        let mut files = Vec::new();
        while !buf.is_empty() {
            let (tag, wire) = prost::encoding::decode_key(&mut buf).unwrap();
            assert_eq!((tag, wire), (1, prost::encoding::WireType::LengthDelimited));
            let len = prost::encoding::decode_varint(&mut buf).unwrap() as usize;
            files.push(buf[..len].to_vec());
            buf = &buf[len..];
        }
        files
    }
    let all = raw_files(FILE_DESCRIPTOR_SET);
    let selected = raw_files(&descriptor_set_of(|name| name == FORWARD_AUTH_PROTO));
    assert!(!selected.is_empty());
    for file in &selected {
        assert!(all.contains(file), "a selected file changed on the way");
    }
}

/// RPCs served over gRPC only, by decision: an RPC without a
/// `google.api.http` rule is unreachable through the transcoder, so each
/// one here is a choice, not an oversight.
const INTERNAL_RPCS: &[&str] = &[
    // The application's page calls these over gRPC-Web on its own origin,
    // with the session cookie in the request metadata; no REST form exists.
    "sid.v1.authn.ApplicationSessionService/EndApplicationSession",
    "sid.v1.authn.ApplicationSessionService/GetApplicationSession",
    // The RFC 6749 / 8628 / 7009 / 7662 HTTP forms are OidcProviderService's
    // issuer endpoints over the same logic; these are the typed gRPC form.
    "sid.v1.authn.AuthService/OAuth2Authorize",
    "sid.v1.authn.AuthService/OAuth2Introspect",
    "sid.v1.authn.AuthService/OAuth2Revoke",
    "sid.v1.authn.AuthService/OAuth2Token",
    "sid.v1.authn.AuthService/StartDeviceAuthorization",
    // The issuer registry the forward-auth decision reads; relying parties
    // use OidcProviderService. A resource's configured verifier has its
    // sender proofs admitted by the issuer over the same integration.
    "sid.v1.authn.OidcIssuerService/AdmitSenderProof",
    "sid.v1.authn.OidcIssuerService/GetOidcIssuer",
    "sid.v1.authn.OidcIssuerService/GetProtectedResource",
    // Called only by the credential service, under its own service
    // identity, to have the history evaluator select an operation's domains.
    "sid.v1.authn.PasswordHistoryEvaluatorService/PreparePasswordHistory",
    // The account BFF reaches it over the deployment's gRPC channel; a
    // browser or relying party has no business with it.
    "sid.v1.authn.SystemIntegrationService/GetAccountConnection",
    // The event stream is a gRPC channel for native and gRPC-Web consumers
    // (event-system.md, Channel 1).
    "sid.v1.events.EventStreamService/Replay",
    "sid.v1.events.EventStreamService/Subscribe",
    // Another installation looks up which of this host's sites serves a
    // domain; no browser or application calls it.
    "sid.v1.federation.SiteLookupService/ResolveServedDomain",
    // RFC 7591 / 7592 registration is OidcProviderService's issuer endpoints.
    "sid.v1.projects.ProjectService/DeleteRegisteredClient",
    "sid.v1.projects.ProjectService/GetRegisteredClient",
    "sid.v1.projects.ProjectService/RegisterClient",
    "sid.v1.projects.ProjectService/UpdateRegisteredClient",
    // The RFC 7644 HTTP form is ScimProtocolService over the same operations;
    // ProtoJSON of these messages is not the SCIM wire format.
    "sid.v1.scim.ScimService/CreateGroup",
    "sid.v1.scim.ScimService/CreateUser",
    "sid.v1.scim.ScimService/DeleteGroup",
    "sid.v1.scim.ScimService/DeleteUser",
    "sid.v1.scim.ScimService/GetGroup",
    "sid.v1.scim.ScimService/GetResourceTypes",
    "sid.v1.scim.ScimService/GetSchemas",
    "sid.v1.scim.ScimService/GetServiceProviderConfig",
    "sid.v1.scim.ScimService/GetUser",
    "sid.v1.scim.ScimService/ListGroups",
    "sid.v1.scim.ScimService/ListUsers",
    "sid.v1.scim.ScimService/PatchGroup",
    "sid.v1.scim.ScimService/PatchUser",
    "sid.v1.scim.ScimService/ReplaceGroup",
    "sid.v1.scim.ScimService/ReplaceUser",
    // UI hosts follow the settings over gRPC and serve them in their own
    // configuration; a browser reads that, never the stream.
    "sid.v1.ui.PublicUiSettingsService/WatchPublicUiSettings",
];

/// Every CE RPC has a `google.api.http` rule or is listed as deliberately
/// internal; a listed RPC that gains a rule or disappears is removed from
/// the list.
#[test]
fn every_rpc_is_annotated_or_deliberately_internal() {
    let pool = prost_reflect::DescriptorPool::decode(FILE_DESCRIPTOR_SET).unwrap();
    let http = pool
        .get_extension_by_name("google.api.http")
        .expect("google/api/annotations.proto is in the set");
    let mut unannotated = Vec::new();
    for service in pool.services() {
        if !service.package_name().starts_with("sid.v1") {
            continue;
        }
        for method in service.methods() {
            if !method.options().has_extension(&http) {
                unannotated.push(format!("{}/{}", service.full_name(), method.name()));
            }
        }
    }
    unannotated.sort();
    let mut internal: Vec<String> = INTERNAL_RPCS.iter().map(|s| (*s).to_owned()).collect();
    internal.sort();
    assert_eq!(unannotated, internal);
}

/// The registration result names only the installed credential, as its first
/// and only field: no Profile identifier under any name or number, so a
/// client cannot read one from it.
#[test]
fn registration_results_name_only_the_credential() {
    let pool = prost_reflect::DescriptorPool::decode(FILE_DESCRIPTOR_SET).unwrap();
    for message in ["sid.v1.authn.OpaqueZkppRegistrationFinishResponse"] {
        let descriptor = pool.get_message_by_name(message).expect(message);
        let fields: Vec<(String, u32, String)> = descriptor
            .fields()
            .map(|f| {
                let kind = match f.kind() {
                    prost_reflect::Kind::Message(m) => m.full_name().to_owned(),
                    other => format!("{other:?}"),
                };
                (f.name().to_owned(), f.number(), kind)
            })
            .collect();
        assert_eq!(
            fields,
            vec![(
                "credential_id".to_owned(),
                1,
                "sid.v1.ids.CredentialId".to_owned()
            )],
            "{message}"
        );
    }
}

/// Every file comes after the files it imports, so the set loads in order.
#[test]
fn files_follow_their_imports() {
    let set = prost_types::FileDescriptorSet::decode(
        descriptor_set_of(|name| name == FORWARD_AUTH_PROTO).as_slice(),
    )
    .unwrap();
    let mut seen = std::collections::HashSet::new();
    for file in &set.file {
        for dependency in &file.dependency {
            assert!(
                seen.contains(dependency.as_str()),
                "{} before {dependency}",
                file.name()
            );
        }
        seen.insert(file.name());
    }
}

/// The login policy value types file declares only its two enums and imports
/// nothing, so a schema stating a policy value imports no service with it;
/// and the values keep the numbers other schemas' fields carry.
#[test]
fn the_login_policy_value_types_file_is_types_only() {
    use crate::sid::v1::admin::{AssuranceLevel, EnforcementMode};

    let set = prost_types::FileDescriptorSet::decode(FILE_DESCRIPTOR_SET).unwrap();
    let file = set
        .file
        .iter()
        .find(|file| file.name() == "sid/v1/admin/login_policy_types.proto")
        .expect("the value types file");
    assert!(file.dependency.is_empty(), "{:?}", file.dependency);
    assert!(file.message_type.is_empty());
    assert!(file.service.is_empty());
    assert!(file.extension.is_empty());
    let mut enums: Vec<&str> = file.enum_type.iter().map(|e| e.name()).collect();
    enums.sort_unstable();
    assert_eq!(enums, ["AssuranceLevel", "EnforcementMode"]);

    assert_eq!(
        [
            AssuranceLevel::Unspecified,
            AssuranceLevel::Basic,
            AssuranceLevel::Standard,
            AssuranceLevel::Elevated,
            AssuranceLevel::Critical,
        ]
        .map(|level| level as i32),
        [0, 1, 2, 3, 4]
    );
    assert_eq!(
        [
            EnforcementMode::Unspecified,
            EnforcementMode::Hard,
            EnforcementMode::Soft,
            EnforcementMode::Audit,
        ]
        .map(|mode| mode as i32),
        [0, 1, 2, 3]
    );
}
