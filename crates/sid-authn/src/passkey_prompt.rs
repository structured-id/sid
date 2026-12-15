// SPDX-License-Identifier: AGPL-3.0-only
//! Passkey Registration Prompt Service.
//!
//! Decides whether and how to prompt users to register a passkey
//! after password-based authentication.
//!
//! Escalation: banner (skips 0-2) → modal (skips 3+) → stop (skip_limit).
//! Cooldown: skip counter resets after `skip_cooldown_days` of inactivity.
//! State persisted via ProfileMetadata (key = `passkey_prompt_state`).

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sid_core::models::security_policy::{PasskeyPromptConfig, PasskeyPromptMode};

/// ProfileMetadata key for passkey prompt state.
pub const PROFILE_METADATA_KEY: &str = "passkey_prompt_state";

/// Persisted state for a profile's passkey prompt interactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyPromptState {
    /// Number of times the user dismissed the prompt.
    pub skip_count: u32,
    /// When the user first dismissed the prompt.
    pub first_skipped_at: Option<Timestamp>,
    /// When the user last dismissed the prompt.
    pub last_skipped_at: Option<Timestamp>,
}

impl PasskeyPromptState {
    /// Create a new empty state.
    pub fn new() -> Self {
        Self {
            skip_count: 0,
            first_skipped_at: None,
            last_skipped_at: None,
        }
    }
}

impl Default for PasskeyPromptState {
    fn default() -> Self {
        Self::new()
    }
}

/// What kind of prompt to show the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptDecision {
    /// Dismissible banner at top of page.
    Banner,
    /// Modal dialog with benefits explanation.
    Modal,
    /// No prompt (has passkey, mode=none, or skip_limit exhausted).
    None,
}

impl PromptDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Banner => "banner",
            Self::Modal => "modal",
            Self::None => "none",
        }
    }
}

/// Decide what prompt to show based on policy, state, credentials and the
/// `amr` the current session's sign-in recorded.
pub fn decide(
    config: &PasskeyPromptConfig,
    state: Option<&PasskeyPromptState>,
    has_passkey: bool,
    signed_in_with: &[String],
) -> PromptDecision {
    // Already has passkey — no prompt needed.
    if has_passkey {
        return PromptDecision::None;
    }

    // Mode = none — voluntary only.
    if config.mode == PasskeyPromptMode::None {
        return PromptDecision::None;
    }

    // Shown only after the sign-in the policy names (`show_after`).
    if !config.show_after.admits(signed_in_with) {
        return PromptDecision::None;
    }

    let state = match state {
        Some(s) => s,
        // First time seeing this user — show banner.
        None => return PromptDecision::Banner,
    };

    // Check cooldown reset: if last skip was > cooldown_days ago, treat as fresh.
    if cooled_down(state, config.skip_cooldown_days, Timestamp::now()) {
        return PromptDecision::Banner;
    }

    // Exhausted skip limit — stop nagging.
    if state.skip_count >= config.skip_limit {
        return PromptDecision::None;
    }

    // Escalation: skips 0-2 → banner, 3+ → modal.
    if state.skip_count >= 3 {
        PromptDecision::Modal
    } else {
        PromptDecision::Banner
    }
}

/// `n` whole days.
fn days(n: i64) -> SignedDuration {
    SignedDuration::from_hours(n * 24)
}

/// Whether more than `cooldown_days` have passed since the last dismissal:
/// the one test both showing the prompt and recording a dismissal use, so a
/// count that `decide` treats as reset is also reset when the next skip is
/// recorded.
fn cooled_down(state: &PasskeyPromptState, cooldown_days: u32, now: Timestamp) -> bool {
    state
        .last_skipped_at
        .is_some_and(|last| now.duration_since(last) > days(i64::from(cooldown_days)))
}

/// Record a prompt dismissal. Returns updated state.
///
/// Handles cooldown reset: if last skip was > `cooldown_days` ago,
/// counter resets to 0 before incrementing.
pub fn record_dismissal(
    state: Option<PasskeyPromptState>,
    cooldown_days: u32,
) -> PasskeyPromptState {
    let now = Timestamp::now();
    match state {
        Some(mut s) => {
            if cooled_down(&s, cooldown_days, now) {
                s.skip_count = 0;
                s.first_skipped_at = Some(now);
            }
            s.skip_count += 1;
            s.last_skipped_at = Some(now);
            s
        }
        None => PasskeyPromptState {
            skip_count: 1,
            first_skipped_at: Some(now),
            last_skipped_at: Some(now),
        },
    }
}

#[cfg(test)]
mod tests;
