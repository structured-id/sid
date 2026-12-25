// SPDX-License-Identifier: AGPL-3.0-only
//! Solving the CAPTCHA a sign-in was asked for, through the gate every
//! authority shares.

use std::net::IpAddr;

use sid_authn::captcha::CaptchaSolveError;

use super::SignIn;

impl SignIn {
    /// The pass for the sign-in that was asked `challenge_id`, once the
    /// provider accepts `token` as its solution from `client_ip`.
    pub async fn solve_captcha(
        &self,
        challenge_id: &str,
        token: &str,
        client_ip: Option<IpAddr>,
    ) -> Result<String, CaptchaSolveError> {
        self.shared
            .captcha_gate
            .solve(
                self.shared.captcha_provider.as_ref(),
                challenge_id,
                token,
                client_ip,
            )
            .await
    }
}

#[cfg(test)]
mod tests;
