// SPDX-License-Identifier: AGPL-3.0-only
//! A published revocation list is accepted only as its issuer's complete,
//! signed statement. Each test reads one fixed list of the development
//! platform's generator: the issuer's own, and each wrong one.

use std::time::SystemTime;

use super::{IssuedStatus, StatusError, verify_status};
use crate::test_support::fixture;

/// The status test fixture `name`.
fn status(name: &str) -> Vec<u8> {
    fixture(&format!("status/{name}"))
}

/// The issuer's certificate: an authority that signs certificates and
/// revocation lists, naming its key `[7; 20]`.
fn issuer() -> Vec<u8> {
    status("issuer")
}

fn accepted(list: &str) -> Result<IssuedStatus, StatusError> {
    verify_status(&status(list), &issuer())
}

/// The accepted list (number 5, revoking serials 7 and 9) states its number,
/// the end of its evidence and every serial it revokes, as the certificates
/// carry them.
#[test]
fn an_issuers_list_states_what_it_revoked() {
    let status = accepted("list").unwrap();
    assert_eq!(status.number, 5);
    assert_eq!(status.revoked, vec![vec![7u8], vec![9u8]]);
    assert!(status.revokes(&[9]));
    assert!(!status.revokes(&[8]));
    assert!(status.next_update > SystemTime::now());
    assert!(status.this_update < status.next_update);
}

/// A list that revokes nothing is still the issuer's statement: absence of
/// a revocation is shown only by such a list.
#[test]
fn an_empty_list_is_a_statement() {
    assert!(accepted("list-empty").unwrap().revoked.is_empty());
}

/// Bug prevented: anyone can write a list naming an issuer. One signed with
/// another key is not that issuer's, whatever it names.
#[test]
fn a_list_signed_with_another_key_is_refused() {
    assert_eq!(accepted("list-by-stranger"), Err(StatusError::Signature));
}

/// Bug prevented: a list changed after it was signed (a revocation taken
/// out) must not be read as the issuer's.
#[test]
fn a_list_changed_after_signing_is_refused() {
    assert_eq!(accepted("list-changed"), Err(StatusError::Signature));
}

/// A list of another issuer's name, or naming another key of the same
/// name, says nothing of this issuer's certificates.
#[test]
fn another_issuers_list_is_refused() {
    assert_eq!(accepted("list-another-name"), Err(StatusError::OtherIssuer));
    assert_eq!(accepted("list-another-key"), Err(StatusError::OtherIssuer));
}

/// A list without a number cannot be ordered against the one held, without
/// a next update has no end of evidence, and without the issuer's key
/// identifier does not name the key that signed it.
#[test]
fn an_incomplete_list_is_refused() {
    assert_eq!(
        accepted("list-unnumbered"),
        Err(StatusError::Missing("number"))
    );
    assert_eq!(
        accepted("list-endless"),
        Err(StatusError::Missing("next update"))
    );
    assert_eq!(
        accepted("list-unkeyed"),
        Err(StatusError::Missing("authority key identifier"))
    );
    assert_eq!(accepted("list-backwards"), Err(StatusError::UpdateOrder));
}

/// Bug prevented: a critical extension changes what a list means (a delta
/// or a partial list, RFC 5280 §§5.2.4, 5.2.5). One this verifier does not
/// process is refused, on the list and on an entry, never read as a
/// complete list.
#[test]
fn an_unprocessed_critical_extension_is_refused() {
    // deltaCRLIndicator (RFC 5280 §5.2.4): the list holds only changes.
    assert_eq!(
        accepted("list-delta"),
        Err(StatusError::UnrecognizedCritical)
    );
    // An extension that is not critical does not change this list's meaning
    // for a verifier that may ignore it (RFC 5280 §5.2).
    assert_eq!(accepted("list-noted").unwrap().number, 5);
    assert_eq!(
        accepted("list-entry-demand"),
        Err(StatusError::UnrecognizedCritical)
    );
}

/// The same extension twice has no single answer.
#[test]
fn a_repeated_extension_is_refused() {
    assert!(matches!(
        accepted("list-repeated"),
        Err(StatusError::DuplicateExtension | StatusError::Encoding(_))
    ));
}

/// Bug prevented: a certificate whose key usage does not allow signing
/// revocation lists (RFC 5280 §4.2.1.3) revoking its issuer's other
/// certificates, or hiding their revocation.
#[test]
fn an_issuer_not_allowed_to_sign_lists_is_refused() {
    assert_eq!(
        verify_status(&status("list"), &status("issuer-signing-only-certificates")),
        Err(StatusError::NotAuthorized)
    );
}

/// Bytes that are no list, and a certificate that is none, are refused as
/// such.
#[test]
fn what_is_not_a_list_is_refused() {
    assert!(matches!(
        verify_status(b"not a list", &issuer()),
        Err(StatusError::Encoding(_))
    ));
    assert!(matches!(
        verify_status(&status("list"), b"not a certificate"),
        Err(StatusError::Encoding(_))
    ));
}
