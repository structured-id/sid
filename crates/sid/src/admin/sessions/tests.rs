// SPDX-License-Identifier: AGPL-3.0-only
//! The day's peak of concurrent sessions, counted from when each session was
//! active, and the sign-in method read from a session's recorded methods.

use jiff::{SignedDuration, Timestamp};

use super::{SessionAuthMethod, auth_method, day_start, peak_active};

fn at(hours: i64) -> Timestamp {
    Timestamp::from_second(1_800_000_000 / 86_400 * 86_400).unwrap()
        + SignedDuration::from_hours(hours)
}

/// Ten sessions that lived past midnight and all ended before the first
/// read, with no sign-in since, make a peak of ten for the new day.
#[test]
fn sessions_past_midnight_that_ended_before_the_read_count() {
    let since = at(0);
    let intervals: Vec<_> = (0..10).map(|_| (at(-3), at(2))).collect();
    assert_eq!(peak_active(&intervals, since, at(9)), 10);
}

/// A session ending at the instant another starts is not active with it.
#[test]
fn an_end_at_a_start_is_not_overlap() {
    let intervals = [(at(1), at(3)), (at(3), at(5))];
    assert_eq!(peak_active(&intervals, at(0), at(6)), 1);
}

/// Overlaps are counted where they happen, and sessions still active count
/// to `now`.
#[test]
fn the_peak_is_the_largest_overlap() {
    let intervals = [
        (at(1), at(4)),
        (at(2), at(6)),
        (at(3), at(10)),
        (at(5), at(10)),
        (at(7), at(8)),
    ];
    assert_eq!(peak_active(&intervals, at(0), at(9)), 3);
}

/// Sessions that ended before the day, or start after `now`, count for none.
#[test]
fn intervals_outside_the_day_count_for_none() {
    let intervals = [(at(-5), at(-1)), (at(10), at(11)), (at(-1), at(0))];
    assert_eq!(peak_active(&intervals, at(0), at(9)), 0);
}

/// The day starts at UTC midnight.
#[test]
fn the_day_starts_at_utc_midnight() {
    assert_eq!(day_start(at(13) + SignedDuration::from_secs(7)), at(0));
    assert_eq!(day_start(at(0)), at(0));
}

/// A session `external` signed in with `amr`.
fn signed_in(
    external: Option<sid_core::models::ExternalSignIn>,
    amr: &[&str],
) -> sid_core::models::Session {
    let mut session = sid_core::models::Session::new(
        sid_core::models::ProfileId::generate(),
        None,
        jiff::Timestamp::now() + SignedDuration::from_hours(1),
    );
    session.amr = amr.iter().map(|s| s.to_string()).collect();
    session.external_sign_in = external;
    session
}

/// A session another identity provider signed in is single sign-on whatever
/// methods it records: an upstream provider's, which records none, and a
/// trusted issuer's evidence attesting a password. The same password
/// verified by SID itself is a password. Bug prevented: SSO read only from
/// a `fed` method nothing records, so every SSO session showed as
/// unspecified or as a local password.
#[test]
fn single_sign_on_follows_who_signed_the_user_in() {
    use sid_core::models::ExternalSignIn;
    assert_eq!(
        auth_method(&signed_in(Some(ExternalSignIn::Upstream), &[])),
        SessionAuthMethod::Sso
    );
    assert_eq!(
        auth_method(&signed_in(Some(ExternalSignIn::Federated), &["pwd"])),
        SessionAuthMethod::Sso
    );
    assert_eq!(
        auth_method(&signed_in(None, &["pwd"])),
        SessionAuthMethod::Password
    );
}

/// `mca` is the sign-in method only when nothing else signed the user in:
/// alone it is a mailbox sign-in. A recovery code also records `mca` and
/// is no independent second factor, so beside a password or a passkey the
/// session lists by that method; a code generator beside it is
/// multi-factor. Bug prevented: a password sign-in completed by a recovery
/// code listed as a magic link.
#[test]
fn a_recovery_code_keeps_the_method_that_signed_in() {
    let m = |amr: &[&str]| auth_method(&signed_in(None, amr));
    assert_eq!(m(&["pwd", "mca"]), SessionAuthMethod::Password);
    assert_eq!(m(&["hwk", "pop", "mca"]), SessionAuthMethod::Passkey);
    assert_eq!(m(&["mca", "otp"]), SessionAuthMethod::Mfa);
    assert_eq!(m(&["pwd", "otp", "mca"]), SessionAuthMethod::Mfa);
    assert_eq!(m(&["mca"]), SessionAuthMethod::MagicLink);
}

/// Without another provider the method is read from the recorded methods:
/// mailbox possession, more than one factor, a passkey, a password.
#[test]
fn the_sign_in_method_follows_the_recorded_methods() {
    let m = |amr: &[&str]| auth_method(&signed_in(None, amr));
    assert_eq!(m(&["mca"]), SessionAuthMethod::MagicLink);
    assert_eq!(m(&["pwd", "otp"]), SessionAuthMethod::Mfa);
    assert_eq!(m(&["pwd", "hwk"]), SessionAuthMethod::Mfa);
    assert_eq!(m(&["hwk"]), SessionAuthMethod::Passkey);
    // What a passkey sign-in records: its key kind and proof of possession,
    // and `mfa` when the user was verified (RFC 8176).
    assert_eq!(m(&["swk", "pop"]), SessionAuthMethod::Passkey);
    assert_eq!(m(&["hwk", "pop"]), SessionAuthMethod::Passkey);
    assert_eq!(m(&["swk", "pop", "mfa"]), SessionAuthMethod::Mfa);
    assert_eq!(m(&["hwk", "pop", "mfa"]), SessionAuthMethod::Mfa);
    assert_eq!(m(&["pwd"]), SessionAuthMethod::Password);
    assert_eq!(m(&[]), SessionAuthMethod::Unspecified);
}
