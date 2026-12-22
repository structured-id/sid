// SPDX-License-Identifier: AGPL-3.0-only
// Written by the fixture generator; do not edit. Each certificate
// and revocation list below is a fixed vector the tests verify.

/// The organizations every fixture set covers.
pub const ORGANIZATIONS: [uuid::Uuid; 6] = [
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000a0a),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000b0b),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000c0c),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000d0d),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000e0e),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000f0f),
];
/// The Bindings every passport fixture covers.
pub const BINDINGS: [uuid::Uuid; 9] = [
    uuid::Uuid::from_u128(0x0192f3a47c1e7b2a9d4e3f5a6b7c8d9e),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000101),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000102),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000103),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000104),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000105),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000106),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000107),
    uuid::Uuid::from_u128(0x0192f3a4000070008000000000000108),
];

/// The fixture `name`, as the generator wrote it.
pub(crate) fn find(name: &str) -> Option<&'static [u8]> {
    Some(match name {
        "admission/neighbour" => include_bytes!("admission/neighbour.der"),
        "admission/site" => include_bytes!("admission/site.der"),
        "binding_passport/corporate" => include_bytes!("binding_passport/corporate.der"),
        "binding_passport/critical-assurance" => {
            include_bytes!("binding_passport/critical-assurance.der")
        }
        "binding_passport/critical-instance" => {
            include_bytes!("binding_passport/critical-instance.der")
        }
        "binding_passport/critical-recipient" => {
            include_bytes!("binding_passport/critical-recipient.der")
        }
        "binding_passport/critical-root" => include_bytes!("binding_passport/critical-root.der"),
        "binding_passport/duplicate-assurance" => {
            include_bytes!("binding_passport/duplicate-assurance.der")
        }
        "binding_passport/duplicate-instance" => {
            include_bytes!("binding_passport/duplicate-instance.der")
        }
        "binding_passport/duplicate-recipient" => {
            include_bytes!("binding_passport/duplicate-recipient.der")
        }
        "binding_passport/duplicate-root" => include_bytes!("binding_passport/duplicate-root.der"),
        "binding_passport/malformed-assurance" => {
            include_bytes!("binding_passport/malformed-assurance.der")
        }
        "binding_passport/malformed-instance" => {
            include_bytes!("binding_passport/malformed-instance.der")
        }
        "binding_passport/malformed-recipient" => {
            include_bytes!("binding_passport/malformed-recipient.der")
        }
        "binding_passport/malformed-root" => include_bytes!("binding_passport/malformed-root.der"),
        "binding_passport/missing-assurance" => {
            include_bytes!("binding_passport/missing-assurance.der")
        }
        "binding_passport/missing-instance" => {
            include_bytes!("binding_passport/missing-instance.der")
        }
        "binding_passport/missing-recipient" => {
            include_bytes!("binding_passport/missing-recipient.der")
        }
        "binding_passport/missing-root" => include_bytes!("binding_passport/missing-root.der"),
        "binding_passport/mixed-allocation" => {
            include_bytes!("binding_passport/mixed-allocation.der")
        }
        "binding_passport/other-purpose" => include_bytes!("binding_passport/other-purpose.der"),
        "binding_passport/personal" => include_bytes!("binding_passport/personal.der"),
        "binding_passport/subject-0" => include_bytes!("binding_passport/subject-0.der"),
        "binding_passport/subject-1" => include_bytes!("binding_passport/subject-1.der"),
        "binding_passport/subject-2" => include_bytes!("binding_passport/subject-2.der"),
        "binding_passport/subject-3" => include_bytes!("binding_passport/subject-3.der"),
        "binding_passport/subject-4" => include_bytes!("binding_passport/subject-4.der"),
        "binding_passport/subject-5" => include_bytes!("binding_passport/subject-5.der"),
        "binding_passport/subject-6" => include_bytes!("binding_passport/subject-6.der"),
        "binding_passport/subject-7" => include_bytes!("binding_passport/subject-7.der"),
        "binding_passport/without-purpose" => {
            include_bytes!("binding_passport/without-purpose.der")
        }
        "field-signer/0192f3a4-0000-7000-8000-000000000a0a" => {
            include_bytes!("field-signer/0192f3a4-0000-7000-8000-000000000a0a.der")
        }
        "field-signer/0192f3a4-0000-7000-8000-000000000a0a/1.3.6.1.4.1.32473.2.11" => {
            include_bytes!(
                "field-signer/0192f3a4-0000-7000-8000-000000000a0a/1.3.6.1.4.1.32473.2.11.der"
            )
        }
        "field-signer/0192f3a4-0000-7000-8000-000000000b0b" => {
            include_bytes!("field-signer/0192f3a4-0000-7000-8000-000000000b0b.der")
        }
        "field-signer/0192f3a4-0000-7000-8000-000000000c0c" => {
            include_bytes!("field-signer/0192f3a4-0000-7000-8000-000000000c0c.der")
        }
        "field-signer/0192f3a4-0000-7000-8000-000000000d0d" => {
            include_bytes!("field-signer/0192f3a4-0000-7000-8000-000000000d0d.der")
        }
        "field-signer/0192f3a4-0000-7000-8000-000000000e0e" => {
            include_bytes!("field-signer/0192f3a4-0000-7000-8000-000000000e0e.der")
        }
        "field-signer/0192f3a4-0000-7000-8000-000000000f0f" => {
            include_bytes!("field-signer/0192f3a4-0000-7000-8000-000000000f0f.der")
        }
        "field-signer/platform" => include_bytes!("field-signer/platform.der"),
        "organization/0192f3a4-0000-7000-8000-000000000a0a/ca" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/ca.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-1-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-1-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-1-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-1-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-1-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-1-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-1-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-1-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-2-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-2-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-2-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-2-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-2-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-2-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-2-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-2-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-3-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-3-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-3-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-3-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-3-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-3-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-3-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-3-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-4-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-4-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-4-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-4-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-4-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-4-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000a0a/status-4-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000a0a/status-4-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/ca" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/ca.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-1-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-1-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-1-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-1-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-1-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-1-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-1-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-1-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-2-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-2-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-2-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-2-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-2-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-2-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-2-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-2-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-3-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-3-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-3-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-3-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-3-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-3-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-3-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-3-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-4-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-4-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-4-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-4-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-4-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-4-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000b0b/status-4-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000b0b/status-4-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/ca" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/ca.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-1-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-1-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-1-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-1-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-1-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-1-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-1-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-1-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-2-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-2-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-2-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-2-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-2-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-2-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-2-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-2-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-3-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-3-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-3-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-3-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-3-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-3-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-3-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-3-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-4-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-4-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-4-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-4-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-4-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-4-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000c0c/status-4-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000c0c/status-4-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/ca" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/ca.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-1-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-1-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-1-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-1-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-1-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-1-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-1-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-1-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-2-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-2-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-2-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-2-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-2-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-2-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-2-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-2-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-3-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-3-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-3-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-3-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-3-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-3-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-3-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-3-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-4-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-4-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-4-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-4-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-4-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-4-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000d0d/status-4-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000d0d/status-4-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/ca" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/ca.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-1-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-1-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-1-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-1-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-1-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-1-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-1-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-1-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-2-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-2-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-2-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-2-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-2-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-2-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-2-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-2-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-3-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-3-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-3-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-3-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-3-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-3-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-3-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-3-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-4-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-4-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-4-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-4-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-4-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-4-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000e0e/status-4-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000e0e/status-4-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/ca" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/ca.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-1-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-1-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-1-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-1-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-1-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-1-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-1-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-1-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-2-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-2-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-2-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-2-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-2-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-2-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-2-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-2-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-3-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-3-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-3-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-3-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-3-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-3-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-3-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-3-none.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-4-13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-4-13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-4-9" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-4-9.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-4-9_13" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-4-9_13.der")
        }
        "organization/0192f3a4-0000-7000-8000-000000000f0f/status-4-none" => {
            include_bytes!("organization/0192f3a4-0000-7000-8000-000000000f0f/status-4-none.der")
        }
        "organization_scope/exact" => include_bytes!("organization_scope/exact.der"),
        "organization_scope/exclusion" => include_bytes!("organization_scope/exclusion.der"),
        "organization_scope/named-otherwise" => {
            include_bytes!("organization_scope/named-otherwise.der")
        }
        "organization_scope/narrower-subtree" => {
            include_bytes!("organization_scope/narrower-subtree.der")
        }
        "organization_scope/no-constraint" => {
            include_bytes!("organization_scope/no-constraint.der")
        }
        "organization_scope/not-critical" => include_bytes!("organization_scope/not-critical.der"),
        "organization_scope/other-subtree" => {
            include_bytes!("organization_scope/other-subtree.der")
        }
        "organization_scope/second-subtree" => {
            include_bytes!("organization_scope/second-subtree.der")
        }
        "participant/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000001/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000001/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000002/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000002/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000003/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000003/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000004/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000004/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000005/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000005/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000006/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000006/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000007/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000007/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000008/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000008/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/0b2768e877f7a146" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/0b2768e877f7a146.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/300e7a3e0e60eae0.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/391b5efc58ea4258" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/391b5efc58ea4258.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/9a2de8417ec4bed9" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/8bd006f9f5e9e8c6/9a2de8417ec4bed9.der"
            )
        }
        "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/ce97ec20d43661a1/300e7a3e0e60eae0" =>
        {
            include_bytes!(
                "participant/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000c0c/ce97ec20d43661a1/300e7a3e0e60eae0.der"
            )
        }
        "participant/case-0" => include_bytes!("participant/case-0.der"),
        "participant/case-1" => include_bytes!("participant/case-1.der"),
        "participant/case-10" => include_bytes!("participant/case-10.der"),
        "participant/case-11" => include_bytes!("participant/case-11.der"),
        "participant/case-12" => include_bytes!("participant/case-12.der"),
        "participant/case-13" => include_bytes!("participant/case-13.der"),
        "participant/case-14" => include_bytes!("participant/case-14.der"),
        "participant/case-15" => include_bytes!("participant/case-15.der"),
        "participant/case-16" => include_bytes!("participant/case-16.der"),
        "participant/case-17" => include_bytes!("participant/case-17.der"),
        "participant/case-18" => include_bytes!("participant/case-18.der"),
        "participant/case-2" => include_bytes!("participant/case-2.der"),
        "participant/case-3" => include_bytes!("participant/case-3.der"),
        "participant/case-4" => include_bytes!("participant/case-4.der"),
        "participant/case-5" => include_bytes!("participant/case-5.der"),
        "participant/case-6" => include_bytes!("participant/case-6.der"),
        "participant/case-7" => include_bytes!("participant/case-7.der"),
        "participant/case-8" => include_bytes!("participant/case-8.der"),
        "participant/case-9" => include_bytes!("participant/case-9.der"),
        "participant/subject-0" => include_bytes!("participant/subject-0.der"),
        "participant/subject-1" => include_bytes!("participant/subject-1.der"),
        "participant/subject-2" => include_bytes!("participant/subject-2.der"),
        "participant/subject-3" => include_bytes!("participant/subject-3.der"),
        "participant/subject-4" => include_bytes!("participant/subject-4.der"),
        "participant/subject-5" => include_bytes!("participant/subject-5.der"),
        "participant/subject-6" => include_bytes!("participant/subject-6.der"),
        "participant/subject-7" => include_bytes!("participant/subject-7.der"),
        "participant/subject-8" => include_bytes!("participant/subject-8.der"),
        "participant/two-mounts" => include_bytes!("participant/two-mounts.der"),
        "participant/well-formed" => include_bytes!("participant/well-formed.der"),
        "participant/written" => include_bytes!("participant/written.der"),
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/96b1b766068a736155189873a7739f0306c384de3d610b5c61b8492272ebc5fc" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/96b1b766068a736155189873a7739f0306c384de3d610b5c61b8492272ebc5fc.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/f4a1568eec879165135bd233d1205c88d1634ea9fd1dd8718d83225c743a3d27" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000a0a/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/f4a1568eec879165135bd233d1205c88d1634ea9fd1dd8718d83225c743a3d27.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000b0b/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000c0c/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000d0d/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000e0e/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/corporate/0192f3a4-0000-7000-8000-000000000f0f/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b/1c5c3703be9eae67f104c58776aa0b95bb1600c8e2815b3af92801cbb5de80f3" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b/1c5c3703be9eae67f104c58776aa0b95bb1600c8e2815b3af92801cbb5de80f3.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b/ba89f2fc5ff612872d29d72ca01e0577a3d19dc8340b71ec44c46a5f173d29c2" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b/ba89f2fc5ff612872d29d72ca01e0577a3d19dc8340b71ec44c46a5f173d29c2.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b/bdf9199c5034afe269cb5f88891ebce24f409a623f572c8fa47fa2c5bad9de7e" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000101/0192f3a4-0000-7000-8000-000000000b0b/bdf9199c5034afe269cb5f88891ebce24f409a623f572c8fa47fa2c5bad9de7e.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000102/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000103/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000104/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000105/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000106/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000107/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-0000-7000-8000-000000000108/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b.der"
            )
        }
        "passport/personal/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/96b1b766068a736155189873a7739f0306c384de3d610b5c61b8492272ebc5fc" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/96b1b766068a736155189873a7739f0306c384de3d610b5c61b8492272ebc5fc.der"
            )
        }
        "passport/personal/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/bdf9199c5034afe269cb5f88891ebce24f409a623f572c8fa47fa2c5bad9de7e" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/bdf9199c5034afe269cb5f88891ebce24f409a623f572c8fa47fa2c5bad9de7e.der"
            )
        }
        "passport/personal/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/f4a1568eec879165135bd233d1205c88d1634ea9fd1dd8718d83225c743a3d27" =>
        {
            include_bytes!(
                "passport/personal/0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e/0192f3a4-0000-7000-8000-000000000b0b/f4a1568eec879165135bd233d1205c88d1634ea9fd1dd8718d83225c743a3d27.der"
            )
        }
        "passport_path/authority-end-entity" => {
            include_bytes!("passport_path/authority-end-entity.der")
        }
        "passport_path/authority-mute" => include_bytes!("passport_path/authority-mute.der"),
        "passport_path/authority-no-constraints" => {
            include_bytes!("passport_path/authority-no-constraints.der")
        }
        "passport_path/authority-ten-days" => {
            include_bytes!("passport_path/authority-ten-days.der")
        }
        "passport_path/authority-unconstrained" => {
            include_bytes!("passport_path/authority-unconstrained.der")
        }
        "passport_path/authority-unmarked" => {
            include_bytes!("passport_path/authority-unmarked.der")
        }
        "passport_path/corporate-by-intermediate" => {
            include_bytes!("passport_path/corporate-by-intermediate.der")
        }
        "passport_path/corporate-by-other-organization" => {
            include_bytes!("passport_path/corporate-by-other-organization.der")
        }
        "passport_path/corporate-forged" => include_bytes!("passport_path/corporate-forged.der"),
        "passport_path/corporate-hour" => include_bytes!("passport_path/corporate-hour.der"),
        "passport_path/corporate-ten-days" => {
            include_bytes!("passport_path/corporate-ten-days.der")
        }
        "passport_path/intermediate-day" => include_bytes!("passport_path/intermediate-day.der"),
        "passport_path/intermediate-stranger" => {
            include_bytes!("passport_path/intermediate-stranger.der")
        }
        "passport_path/intermediate-tight" => {
            include_bytes!("passport_path/intermediate-tight.der")
        }
        "passport_path/participant" => include_bytes!("passport_path/participant.der"),
        "passport_path/participant-as-key-association" => {
            include_bytes!("passport_path/participant-as-key-association.der")
        }
        "passport_path/participant-as-passport" => {
            include_bytes!("passport_path/participant-as-passport.der")
        }
        "passport_path/participant-as-tls-server" => {
            include_bytes!("passport_path/participant-as-tls-server.der")
        }
        "passport_path/participant-by-organization" => {
            include_bytes!("passport_path/participant-by-organization.der")
        }
        "passport_path/participant-forged" => {
            include_bytes!("passport_path/participant-forged.der")
        }
        "passport_path/personal-by-organization" => {
            include_bytes!("passport_path/personal-by-organization.der")
        }
        "platform/crl-1-11" => include_bytes!("platform/crl-1-11.der"),
        "platform/crl-1-13" => include_bytes!("platform/crl-1-13.der"),
        "platform/crl-1-3" => include_bytes!("platform/crl-1-3.der"),
        "platform/crl-1-9" => include_bytes!("platform/crl-1-9.der"),
        "platform/crl-1-none" => include_bytes!("platform/crl-1-none.der"),
        "platform/crl-2-11" => include_bytes!("platform/crl-2-11.der"),
        "platform/crl-2-13" => include_bytes!("platform/crl-2-13.der"),
        "platform/crl-2-3" => include_bytes!("platform/crl-2-3.der"),
        "platform/crl-2-9" => include_bytes!("platform/crl-2-9.der"),
        "platform/crl-2-none" => include_bytes!("platform/crl-2-none.der"),
        "platform/crl-3-11" => include_bytes!("platform/crl-3-11.der"),
        "platform/crl-3-13" => include_bytes!("platform/crl-3-13.der"),
        "platform/crl-3-3" => include_bytes!("platform/crl-3-3.der"),
        "platform/crl-3-9" => include_bytes!("platform/crl-3-9.der"),
        "platform/crl-3-none" => include_bytes!("platform/crl-3-none.der"),
        "platform/crl-4-11" => include_bytes!("platform/crl-4-11.der"),
        "platform/crl-4-13" => include_bytes!("platform/crl-4-13.der"),
        "platform/crl-4-3" => include_bytes!("platform/crl-4-3.der"),
        "platform/crl-4-9" => include_bytes!("platform/crl-4-9.der"),
        "platform/crl-4-none" => include_bytes!("platform/crl-4-none.der"),
        "platform/intermediate" => include_bytes!("platform/intermediate.der"),
        "platform/root" => include_bytes!("platform/root.der"),
        "presentation/passport-certificate-signing" => {
            include_bytes!("presentation/passport-certificate-signing.der")
        }
        "presentation/passport-key-agreement" => {
            include_bytes!("presentation/passport-key-agreement.der")
        }
        "presentation/passport-no-key-usage" => {
            include_bytes!("presentation/passport-no-key-usage.der")
        }
        "purpose/eku-1.3.6.1.4.1.32473.2.11" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.32473.2.11.der")
        }
        "purpose/eku-1.3.6.1.4.1.32473.2.11+1.3.6.1.4.1.32473.2.7" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.32473.2.11+1.3.6.1.4.1.32473.2.7.der")
        }
        "purpose/eku-1.3.6.1.4.1.32473.2.11+1.3.6.1.5.5.7.3.1" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.32473.2.11+1.3.6.1.5.5.7.3.1.der")
        }
        "purpose/eku-1.3.6.1.4.1.32473.2.12" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.32473.2.12.der")
        }
        "purpose/eku-1.3.6.1.4.1.32473.2.12+1.3.6.1.4.1.32473.2.11" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.32473.2.12+1.3.6.1.4.1.32473.2.11.der")
        }
        "purpose/eku-1.3.6.1.4.1.32473.2.6+1.3.6.1.4.1.32473.2.7" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.32473.2.6+1.3.6.1.4.1.32473.2.7.der")
        }
        "purpose/eku-1.3.6.1.4.1.32473.2.7" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.32473.2.7.der")
        }
        "purpose/eku-1.3.6.1.4.1.32473.2.9" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.32473.2.9.der")
        }
        "purpose/eku-1.3.6.1.4.1.32473.2.9+1.3.6.1.4.1.32473.2.10" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.32473.2.9+1.3.6.1.4.1.32473.2.10.der")
        }
        "purpose/eku-1.3.6.1.4.1.99999.1.2" => {
            include_bytes!("purpose/eku-1.3.6.1.4.1.99999.1.2.der")
        }
        "purpose/eku-1.3.6.1.5.5.7.3.1" => include_bytes!("purpose/eku-1.3.6.1.5.5.7.3.1.der"),
        "purpose/eku-1.3.6.1.5.5.7.3.1+1.3.6.1.4.1.32473.2.6" => {
            include_bytes!("purpose/eku-1.3.6.1.5.5.7.3.1+1.3.6.1.4.1.32473.2.6.der")
        }
        "purpose/eku-1.3.6.1.5.5.7.3.1+1.3.6.1.4.1.32473.2.7" => {
            include_bytes!("purpose/eku-1.3.6.1.5.5.7.3.1+1.3.6.1.4.1.32473.2.7.der")
        }
        "purpose/eku-1.3.6.1.5.5.7.3.1+1.3.6.1.4.1.32473.2.8" => {
            include_bytes!("purpose/eku-1.3.6.1.5.5.7.3.1+1.3.6.1.4.1.32473.2.8.der")
        }
        "purpose/eku-1.3.6.1.5.5.7.3.2" => include_bytes!("purpose/eku-1.3.6.1.5.5.7.3.2.der"),
        "purpose/eku-2.25.1771063200" => include_bytes!("purpose/eku-2.25.1771063200.der"),
        "purpose/eku-2.25.1771063200+1.3.6.1.4.1.32473.2.11" => {
            include_bytes!("purpose/eku-2.25.1771063200+1.3.6.1.4.1.32473.2.11.der")
        }
        "purpose/eku-2.25.1771063201" => include_bytes!("purpose/eku-2.25.1771063201.der"),
        "purpose/eku-garbage" => include_bytes!("purpose/eku-garbage.der"),
        "purpose/eku-twice" => include_bytes!("purpose/eku-twice.der"),
        "purpose/no-eku" => include_bytes!("purpose/no-eku.der"),
        "recipient/organization-list-forged" => {
            include_bytes!("recipient/organization-list-forged.der")
        }
        "recipient/organization-list-future" => {
            include_bytes!("recipient/organization-list-future.der")
        }
        "recipient/organization-list-hour" => {
            include_bytes!("recipient/organization-list-hour.der")
        }
        "recipient/personal-under-successor" => {
            include_bytes!("recipient/personal-under-successor.der")
        }
        "recipient/platform-list-ending" => include_bytes!("recipient/platform-list-ending.der"),
        "recipient/successor" => include_bytes!("recipient/successor.der"),
        "recipient/successor-list" => include_bytes!("recipient/successor-list.der"),
        "status/issuer" => include_bytes!("status/issuer.der"),
        "status/issuer-signing-only-certificates" => {
            include_bytes!("status/issuer-signing-only-certificates.der")
        }
        "status/list" => include_bytes!("status/list.der"),
        "status/list-another-key" => include_bytes!("status/list-another-key.der"),
        "status/list-another-name" => include_bytes!("status/list-another-name.der"),
        "status/list-backwards" => include_bytes!("status/list-backwards.der"),
        "status/list-by-stranger" => include_bytes!("status/list-by-stranger.der"),
        "status/list-changed" => include_bytes!("status/list-changed.der"),
        "status/list-delta" => include_bytes!("status/list-delta.der"),
        "status/list-empty" => include_bytes!("status/list-empty.der"),
        "status/list-endless" => include_bytes!("status/list-endless.der"),
        "status/list-entry-demand" => include_bytes!("status/list-entry-demand.der"),
        "status/list-noted" => include_bytes!("status/list-noted.der"),
        "status/list-repeated" => include_bytes!("status/list-repeated.der"),
        "status/list-unkeyed" => include_bytes!("status/list-unkeyed.der"),
        "status/list-unnumbered" => include_bytes!("status/list-unnumbered.der"),
        _ => return None,
    })
}
