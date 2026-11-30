// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use sid_core::models::LogoutRetries;

/// Retries back off exponentially from one second and stop growing at sixty:
/// 1 s, 2 s, 4 s, 8 s, 16 s, 32 s, then 60 s for every retry after.
/// Bug prevented: a client set to more than five retries retried every
/// sixteen seconds for ever instead of backing off to the minute.
#[test]
fn test_retry_schedule_doubles_up_to_a_minute() {
    let delays: Vec<u64> = (1..=9).map(|a| LOGOUT_RETRY.after(a).as_secs()).collect();
    assert_eq!(delays, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    assert_eq!(LOGOUT_RETRY.after(1_000_000).as_secs(), 60);
}

/// A client registered without a setting is tried once and five times
/// again, each retry after its own delay: the last of them waits 16 s.
#[test]
fn test_the_default_budget_is_the_first_attempt_and_five_retries() {
    let attempts = LogoutRetries::DEFAULT.attempts();
    assert_eq!(attempts, 6);
    assert_eq!(LOGOUT_RETRY.after(attempts - 1).as_secs(), 16);
}
