// SPDX-License-Identifier: AGPL-3.0-only
//! Login history the anomaly rules read (recent IPs and devices, designated
//! countries) for SQLite backend.

use sid_core::{Error as SidError, Result as SidResult, models::ProfileId};
use sid_plugin::LoginLocation;
use sqlx::Row;
use std::net::IpAddr;

use super::{SqliteBackend, col, fmt_dt, parse_dt};

fn row_to_location(row: &sqlx::sqlite::SqliteRow) -> SidResult<LoginLocation> {
    Ok(LoginLocation {
        country: col(row, "country")?,
        latitude: col(row, "latitude")?,
        longitude: col(row, "longitude")?,
        login_count: col(row, "login_count")?,
        first_seen: super::dt_col(row, "first_seen")?,
        last_seen: super::dt_col(row, "last_seen")?,
        designated: col(row, "designated")?,
    })
}

/// The instant `window` ago, as stored timestamps are written.
fn since(window: std::time::Duration) -> SidResult<String> {
    let start = jiff::SignedDuration::try_from(window)
        .ok()
        .and_then(|w| jiff::Timestamp::now().checked_sub(w).ok())
        .ok_or_else(|| SidError::Storage(format!("history window {window:?} out of range")))?;
    Ok(fmt_dt(&start))
}

impl SqliteBackend {
    pub(crate) async fn get_most_recent_session_ip_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Option<(IpAddr, jiff::Timestamp)>> {
        // A sign-in still owing its second factor is no history.
        let row = sqlx::query(
            "SELECT ip_address, created_at FROM sessions WHERE profile_id = ? \
             AND ip_address IS NOT NULL AND NOT (is_provisional AND scopes = ?) \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(profile_id)
        .bind(sid_core::models::session::SECOND_FACTOR_SCOPE)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))?;
        row.map(|row| {
            let ip: Vec<u8> = col(&row, "ip_address")?;
            Ok((
                super::ip_from_bytes(&ip)?,
                parse_dt(&row.get::<String, _>("created_at")),
            ))
        })
        .transpose()
    }

    pub(crate) async fn has_recent_session_from_ip_impl(
        &self,
        profile_id: ProfileId,
        ip: IpAddr,
        window: std::time::Duration,
    ) -> SidResult<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sessions \
             WHERE profile_id = ? AND ip_address = ? AND created_at > ? \
             AND NOT (is_provisional AND scopes = ?))",
        )
        .bind(profile_id)
        .bind(super::ip_to_bytes(ip))
        .bind(since(window)?)
        .bind(sid_core::models::session::SECOND_FACTOR_SCOPE)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))
    }

    pub(crate) async fn has_recent_session_from_device_impl(
        &self,
        profile_id: ProfileId,
        device_id: uuid::Uuid,
        window: std::time::Duration,
    ) -> SidResult<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sessions \
             WHERE profile_id = ? AND user_agent_fingerprint = ? AND created_at > ? \
             AND NOT (is_provisional AND scopes = ?))",
        )
        .bind(profile_id)
        .bind(device_id)
        .bind(since(window)?)
        .bind(sid_core::models::session::SECOND_FACTOR_SCOPE)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))
    }

    /// Count a login from `country`; it becomes designated once its logins
    /// reach `designated_threshold`.
    pub(crate) async fn record_login_location_impl(
        &self,
        profile_id: ProfileId,
        country: &str,
        latitude: f64,
        longitude: f64,
        designated_threshold: u32,
    ) -> SidResult<()> {
        let now = fmt_dt(&jiff::Timestamp::now());
        sqlx::query(
            "INSERT INTO profile_locations (profile_id, country, latitude, longitude, login_count, first_seen, last_seen, designated) \
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5, 1 >= ?6) \
             ON CONFLICT(profile_id, country) DO UPDATE SET \
                login_count = login_count + 1, last_seen = ?5, \
                latitude = ?3, longitude = ?4, \
                designated = login_count + 1 >= ?6",
        )
        .bind(profile_id)
        .bind(country)
        .bind(latitude)
        .bind(longitude)
        .bind(now)
        .bind(i64::from(designated_threshold))
        .execute(&self.writer)
        .await
        .map_err(|e| SidError::Storage(format!("Record login location failed: {e}")))?;
        Ok(())
    }

    pub(crate) async fn export_login_locations_impl(
        &self,
    ) -> SidResult<Vec<(ProfileId, LoginLocation)>> {
        let rows = sqlx::query("SELECT * FROM profile_locations ORDER BY profile_id, country")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| SidError::Storage(format!("export login locations: {e}")))?;
        rows.iter()
            .map(|row| Ok((col(row, "profile_id")?, row_to_location(row)?)))
            .collect()
    }

    pub(crate) async fn import_login_location_impl(
        &self,
        profile_id: ProfileId,
        location: &LoginLocation,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<bool> {
        let mut tx = self.begin_write().await?;
        let held =
            sqlx::query("SELECT * FROM profile_locations WHERE profile_id = ? AND country = ?")
                .bind(profile_id)
                .bind(&location.country)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| SidError::Storage(format!("import login location: {e}")))?;
        if let Some(row) = held {
            return crate::transfer_repeat(&row_to_location(&row)?, location, "login location");
        }
        sqlx::query(
            "INSERT INTO profile_locations (profile_id, country, latitude, longitude, login_count, \
                 first_seen, last_seen, designated) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(profile_id)
        .bind(&location.country)
        .bind(location.latitude)
        .bind(location.longitude)
        .bind(location.login_count)
        .bind(fmt_dt(&location.first_seen))
        .bind(fmt_dt(&location.last_seen))
        .bind(location.designated)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::insert_error("login location", e))?;
        Self::commit_mutation(tx, &format!("profile:{profile_id}"), ctx).await?;
        Ok(true)
    }

    pub(crate) async fn get_designated_countries_impl(
        &self,
        profile_id: ProfileId,
    ) -> SidResult<Vec<String>> {
        sqlx::query_scalar(
            "SELECT country FROM profile_locations WHERE profile_id = ? AND designated = 1 \
             ORDER BY country",
        )
        .bind(profile_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SidError::Storage(e.to_string()))
    }
}
