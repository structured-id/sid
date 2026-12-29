// SPDX-License-Identifier: AGPL-3.0-only
//! Devices, their hardware attestations and device authorization requests
//! (RFC 8628) in CoordiNode.
//!
//! Trusting a device takes its owner's turn, so the count of trusted
//! devices a trust is checked against conflicts with a concurrent trust. A
//! device authorization is decided, polled and redeemed by writing its own
//! node: of concurrent writers one commits.

use coordinode_core::graph::types::Value;
use jiff::Timestamp;
use sid_core::models::{
    AttestationStatus, Device, DeviceAttestation, DeviceAttestationId, DeviceAuthCodeId,
    DeviceAuthDecision, DeviceAuthStatus, DeviceAuthorizationCode, DeviceCodeRedemption,
    DeviceEnrollment, DeviceId, DevicePoll, DeviceTrustChange, EnrollmentTarget, MutationContext,
    ProfileId, ProjectId, RefreshToken, ResourceId, Session, SessionId,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::{
    CoordinodeBackend, Decision, Params, Row, Statements, claim_first, finalize, get_bool,
    get_bytes, get_int, get_opt_bytes, get_opt_text, get_opt_time, get_parsed, get_text, get_time,
    get_uuid, hold_first, opt_text, opt_time, time, uuid,
};

const DEVICE: &str = "d.id AS id, d.profile_id AS profile_id, d.display_name AS display_name,
    d.device_type AS device_type, d.os_info AS os_info, d.assurance AS assurance,
    d.trusted AS trusted, d.hardware_attested AS hardware_attested,
    d.fingerprint_hash AS fingerprint_hash, d.last_ip_geo AS last_ip_geo,
    d.first_seen_at AS first_seen_at, d.last_seen_at AS last_seen_at";

const ATTESTATION: &str = "a.id AS id, a.device_id AS device_id, a.profile_id AS profile_id,
    a.format AS format, a.key_storage AS key_storage, a.status AS status,
    a.public_jwk AS public_jwk, a.attestation_object AS attestation_object,
    a.attestation_certificate AS attestation_certificate, a.aaguid AS aaguid,
    a.created_at AS created_at, a.updated_at AS updated_at, a.revoked_at AS revoked_at";

const AUTH: &str = "c.id AS id, c.client_id AS client_id,
    c.device_code_hash AS device_code_hash, c.user_code AS user_code, c.scope AS scope,
    c.resource_id AS resource_id, c.status AS status, c.authorized_by AS authorized_by,
    c.project_id AS project_id, c.interval_secs AS interval_secs, c.created_at AS created_at,
    c.expires_at AS expires_at, c.authorized_at AS authorized_at,
    c.last_polled_at AS last_polled_at, c.redeemed_session_id AS redeemed_session_id,
    c.authorizing_session_id AS authorizing_session_id,
    c.authenticated_at AS authenticated_at, c.amr AS amr,
    c.assurance_level AS assurance_level, c.elevation_level AS elevation_level,
    c.elevation_until AS elevation_until, c.external_sign_in AS external_sign_in,
    c.own_use AS own_use";

/// RFC 8628 §3.5: each slow_down adds 5 seconds to the polling interval.
const SLOW_DOWN_STEP_SECS: i32 = 5;

fn bin(bytes: &[u8; 16]) -> Value {
    Value::Binary(bytes.to_vec())
}

fn id<T>(row: &Row, name: &str, from: fn(&[u8]) -> Result<T, sid_ids::IdError>) -> SidResult<T> {
    from(&get_bytes(row, name)?).map_err(|e| SidError::Storage(format!("{name}: {e}")))
}

fn opt_id<T>(
    row: &Row,
    name: &str,
    from: fn(&[u8]) -> Result<T, sid_ids::IdError>,
) -> SidResult<Option<T>> {
    get_opt_bytes(row, name)?
        .map(|b| from(&b).map_err(|e| SidError::Storage(format!("{name}: {e}"))))
        .transpose()
}

/// Commit only the keyed command's completion of a write that changed
/// nothing; without one there is nothing to record.
fn unchanged<T>(tx: &Statements<'_>, ctx: &MutationContext, answer: T) -> SidResult<Decision<T>> {
    match &ctx.operation {
        Some(completion) => {
            super::operation::record(tx, completion)?;
            Ok(Decision::Commit(answer))
        }
        None => Ok(Decision::Abandon(answer)),
    }
}

// === Devices ===

fn device(row: &Row) -> SidResult<Device> {
    Ok(Device {
        id: id(row, "id", DeviceId::from_slice)?,
        profile_id: id(row, "profile_id", ProfileId::from_slice)?,
        display_name: get_opt_text(row, "display_name")?,
        device_type: get_parsed(row, "device_type")?,
        os_info: get_opt_text(row, "os_info")?,
        assurance: get_parsed(row, "assurance")?,
        trusted: get_bool(row, "trusted")?,
        hardware_attested: get_bool(row, "hardware_attested")?,
        fingerprint_hash: get_opt_text(row, "fingerprint_hash")?,
        last_ip_geo: get_opt_text(row, "last_ip_geo")?,
        first_seen_at: get_time(row, "first_seen_at")?,
        last_seen_at: get_time(row, "last_seen_at")?,
    })
}

fn get_device(tx: &Statements<'_>, device_id: DeviceId) -> SidResult<Option<Device>> {
    let rows = tx.run(
        &format!("MATCH (d:SidDevice) WHERE d.id = $id RETURN {DEVICE}"),
        Params::default().with("id", bin(device_id.as_bytes())),
    )?;
    rows.first().map(device).transpose()
}

/// Create device `d` for its owner, claimed: a deletion of the owner that read
/// its devices before this commit conflicts with it rather than leaving the
/// device behind.
fn create(tx: &Statements<'_>, d: &Device) -> SidResult<()> {
    let owner = tx.run(
        "MATCH (p:SidProfile) WHERE p.id = $id RETURN id(p) AS node",
        Params::default().with("id", bin(d.profile_id.as_bytes())),
    )?;
    if !claim_first(tx, &owner)? {
        return Err(SidError::NotFound(format!("profile {}", d.profile_id)));
    }
    if get_device(tx, d.id)?.is_some() {
        return Err(SidError::Conflict("device already exists".into()));
    }
    insert_device(tx, d)
}

/// Create device `d`'s node.
fn insert_device(tx: &Statements<'_>, d: &Device) -> SidResult<()> {
    tx.run(
        "CREATE (d:SidDevice {id: $id, profile_id: $profile_id,
            display_name: $display_name, device_type: $device_type, os_info: $os_info,
            assurance: $assurance, trusted: $trusted,
            hardware_attested: $hardware_attested, fingerprint_hash: $fingerprint_hash,
            last_ip_geo: $last_ip_geo, first_seen_at: $first_seen_at,
            last_seen_at: $last_seen_at})",
        Params::default()
            .with("id", bin(d.id.as_bytes()))
            .with("profile_id", bin(d.profile_id.as_bytes()))
            .with("display_name", opt_text(d.display_name.as_deref()))
            .with("device_type", Value::String(d.device_type.as_str().into()))
            .with("os_info", opt_text(d.os_info.as_deref()))
            .with("assurance", Value::String(d.assurance.as_str().into()))
            .with("trusted", Value::Bool(d.trusted))
            .with("hardware_attested", Value::Bool(d.hardware_attested))
            .with("fingerprint_hash", opt_text(d.fingerprint_hash.as_deref()))
            .with("last_ip_geo", opt_text(d.last_ip_geo.as_deref()))
            .with("first_seen_at", time(d.first_seen_at))
            .with("last_seen_at", time(d.last_seen_at)),
    )?;
    Ok(())
}

/// Hold `device` for the commit and check that `owner` still holds it: a
/// removed device is `NotFound`, another Profile's `Conflict`.
fn owned_device(tx: &Statements<'_>, device: DeviceId, owner: ProfileId) -> SidResult<()> {
    let rows = tx.run(
        "MATCH (d:SidDevice) WHERE d.id = $id RETURN id(d) AS node, d.profile_id AS profile_id",
        Params::default().with("id", bin(device.as_bytes())),
    )?;
    if !hold_first(tx, &rows)? {
        return Err(SidError::NotFound(format!("device {device}")));
    }
    if id(&rows[0], "profile_id", ProfileId::from_slice)? != owner {
        return Err(SidError::Conflict(format!(
            "device {device} is another profile's"
        )));
    }
    Ok(())
}

// === Attestations ===

/// Create attestation `a`'s node; `key_thumbprint` is its key's RFC 7638
/// thumbprint.
fn insert_attestation(
    tx: &Statements<'_>,
    a: &DeviceAttestation,
    key_thumbprint: &str,
) -> SidResult<()> {
    tx.run(
        "CREATE (a:SidDeviceAttestation {id: $id, device_id: $device_id,
        profile_id: $profile_id, format: $format, key_storage: $key_storage,
        status: $status, public_jwk: $public_jwk, key_thumbprint: $key_thumbprint,
        attestation_object: $attestation_object,
        attestation_certificate: $attestation_certificate, aaguid: $aaguid,
        created_at: $created_at, updated_at: $updated_at, revoked_at: $revoked_at})",
        Params::default()
            .with("id", bin(a.id.as_bytes()))
            .with("device_id", bin(a.device_id.as_bytes()))
            .with("profile_id", bin(a.profile_id.as_bytes()))
            .with("format", Value::String(a.format.as_str().into()))
            .with("key_storage", Value::String(a.key_storage.as_str().into()))
            .with("status", Value::String(a.status.as_str().into()))
            .with("public_jwk", Value::String(a.public_jwk.clone()))
            .with("key_thumbprint", Value::String(key_thumbprint.to_owned()))
            .with(
                "attestation_object",
                a.attestation_object
                    .clone()
                    .map_or(Value::Null, Value::Binary),
            )
            .with(
                "attestation_certificate",
                a.attestation_certificate
                    .clone()
                    .map_or(Value::Null, Value::Binary),
            )
            .with("aaguid", opt_text(a.aaguid.as_deref()))
            .with("created_at", time(a.created_at))
            .with("updated_at", time(a.updated_at))
            .with("revoked_at", opt_time(a.revoked_at)),
    )?;
    Ok(())
}

fn attestation(row: &Row) -> SidResult<DeviceAttestation> {
    Ok(DeviceAttestation {
        id: id(row, "id", DeviceAttestationId::from_slice)?,
        device_id: id(row, "device_id", DeviceId::from_slice)?,
        profile_id: id(row, "profile_id", ProfileId::from_slice)?,
        format: get_parsed(row, "format")?,
        key_storage: get_parsed(row, "key_storage")?,
        status: get_parsed(row, "status")?,
        public_jwk: get_text(row, "public_jwk")?,
        attestation_object: get_opt_bytes(row, "attestation_object")?,
        attestation_certificate: get_opt_bytes(row, "attestation_certificate")?,
        aaguid: get_opt_text(row, "aaguid")?,
        created_at: get_time(row, "created_at")?,
        updated_at: get_time(row, "updated_at")?,
        revoked_at: get_opt_time(row, "revoked_at")?,
    })
}

fn attestations_where(
    tx: &Statements<'_>,
    filter: &str,
    value: Value,
) -> SidResult<Vec<DeviceAttestation>> {
    let rows = tx.run(
        &format!("MATCH (a:SidDeviceAttestation) WHERE {filter} RETURN {ATTESTATION}"),
        Params::default().with("value", value),
    )?;
    rows.iter().map(attestation).collect()
}

// === Device authorization ===

fn auth(tx: &Statements<'_>, row: &Row) -> SidResult<DeviceAuthorizationCode> {
    // A session ended since names nothing.
    let redeemed_session_id = match opt_id(row, "redeemed_session_id", SessionId::from_slice)? {
        Some(session) => {
            let live = tx.run(
                "MATCH (s:SidSession) WHERE s.id = $id RETURN s.id AS id",
                Params::default().with("id", bin(session.as_bytes())),
            )?;
            (!live.is_empty()).then_some(session)
        }
        None => None,
    };
    let interval = get_int(row, "interval_secs")?;
    Ok(DeviceAuthorizationCode {
        id: DeviceAuthCodeId(get_uuid(row, "id")?),
        client_id: get_text(row, "client_id")?,
        device_code_hash: get_bytes(row, "device_code_hash")?,
        user_code: get_text(row, "user_code")?,
        scope: get_opt_text(row, "scope")?,
        resource: id(row, "resource_id", ResourceId::from_slice)?,
        status: get_parsed(row, "status")?,
        authorized_by: opt_id(row, "authorized_by", ProfileId::from_slice)?,
        project_id: id(row, "project_id", ProjectId::from_slice)?,
        interval: i32::try_from(interval)
            .map_err(|_| SidError::Storage(format!("interval_secs: {interval}")))?,
        created_at: get_time(row, "created_at")?,
        expires_at: get_time(row, "expires_at")?,
        authorized_at: get_opt_time(row, "authorized_at")?,
        last_polled_at: get_opt_time(row, "last_polled_at")?,
        redeemed_session_id,
        authorized_with: super::session::opt_grant_authentication(row)?,
        own_use: super::session::own_use(row)?,
    })
}

fn auth_where(
    tx: &Statements<'_>,
    filter: &str,
    value: Value,
) -> SidResult<Option<DeviceAuthorizationCode>> {
    let rows = tx.run(
        &format!("MATCH (c:SidDeviceAuth) WHERE {filter} RETURN {AUTH}"),
        Params::default().with("value", value),
    )?;
    rows.first().map(|row| auth(tx, row)).transpose()
}

/// Delete in `tx` the devices of `profile`, and clear it from the device
/// authorizations it decided.
pub(super) fn delete_profile_records(tx: &Statements<'_>, profile: ProfileId) -> SidResult<()> {
    for query in [
        "MATCH (d:SidDevice) WHERE d.profile_id = $id DETACH DELETE d",
        "MATCH (c:SidDeviceAuth) WHERE c.authorized_by = $id SET c.authorized_by = null",
    ] {
        tx.run(query, Params::default().with("id", bin(profile.as_bytes())))?;
    }
    Ok(())
}

/// Delete in `tx` the device authorizations of `project`.
pub(super) fn delete_project_records(tx: &Statements<'_>, project: ProjectId) -> SidResult<()> {
    tx.run(
        "MATCH (c:SidDeviceAuth) WHERE c.project_id = $id DETACH DELETE c",
        Params::default().with("id", bin(project.as_bytes())),
    )?;
    Ok(())
}

impl CoordinodeBackend {
    // === Devices ===

    pub(super) async fn create_device(&self, d: &Device, ctx: MutationContext) -> SidResult<()> {
        let d = d.clone();
        self.mutate(format!("device:{}", d.id), ctx, move |tx| create(tx, &d))
            .await
    }

    pub(super) async fn rename_device(
        &self,
        device_id: DeviceId,
        display_name: Option<&str>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let display_name = display_name.map(str::to_owned);
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (d:SidDevice) WHERE d.id = $id SET d.display_name = $name RETURN {DEVICE}"
                ),
                Params::default()
                    .with("id", bin(device_id.as_bytes()))
                    .with("name", opt_text(display_name.as_deref())),
            )?;
            let Some(row) = rows.first() else {
                return Ok(Decision::Abandon(false));
            };
            let mut ctx = ctx.clone();
            ctx.record_effect(&device(row)?)?;
            finalize(tx, &format!("device:{device_id}"), ctx)?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn set_device_trust(
        &self,
        device_id: DeviceId,
        trusted: bool,
        max_trusted: usize,
        ctx: MutationContext,
    ) -> SidResult<DeviceTrustChange> {
        self.transaction(move |tx| {
            let Some(current) = get_device(tx, device_id)? else {
                return Ok(Decision::Abandon(DeviceTrustChange::NotFound));
            };
            let mut ctx = ctx.clone();
            if current.trusted == trusted {
                ctx.record_effect(&current)?;
                return unchanged(tx, &ctx, DeviceTrustChange::Unchanged);
            }
            if trusted {
                // The owner's turn makes the count and the trust one step.
                tx.run(
                    "MATCH (p:SidProfile) WHERE p.id = $id
                     SET p.device_turn = coalesce(p.device_turn, 0) + 1",
                    Params::default().with("id", bin(current.profile_id.as_bytes())),
                )?;
                let rows = tx.run(
                    "MATCH (d:SidDevice) WHERE d.profile_id = $id AND d.trusted = true
                     RETURN count(d) AS n",
                    Params::default().with("id", bin(current.profile_id.as_bytes())),
                )?;
                let count = super::get_count(&rows)?;
                if usize::try_from(count).is_ok_and(|n| n >= max_trusted) {
                    return Ok(Decision::Abandon(DeviceTrustChange::LimitReached));
                }
            }
            let assurance = match (trusted, current.assurance.as_str()) {
                (true, "unknown" | "recognized") => "trusted",
                (false, "trusted") => "recognized",
                (_, kept) => kept,
            };
            let rows = tx.run(
                &format!(
                    "MATCH (d:SidDevice) WHERE d.id = $id
                     SET d.trusted = $trusted, d.assurance = $assurance, d.last_seen_at = $now
                     RETURN {DEVICE}"
                ),
                Params::default()
                    .with("id", bin(device_id.as_bytes()))
                    .with("trusted", Value::Bool(trusted))
                    .with("assurance", Value::String(assurance.into()))
                    .with("now", time(Timestamp::now())),
            )?;
            let changed = rows
                .first()
                .map(device)
                .transpose()?
                .ok_or_else(|| SidError::Storage("device vanished".into()))?;
            ctx.record_effect(&changed)?;
            finalize(tx, &format!("device:{device_id}"), ctx)?;
            Ok(Decision::Commit(DeviceTrustChange::Changed))
        })
        .await
    }

    pub(super) async fn get_device(&self, device_id: DeviceId) -> SidResult<Option<Device>> {
        self.read(move |tx| get_device(tx, device_id)).await
    }

    pub(super) async fn list_devices_by_profile(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<Device>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (d:SidDevice) WHERE d.profile_id = $id RETURN {DEVICE}"),
                Params::default().with("id", bin(profile.as_bytes())),
            )?;
            rows.iter().map(device).collect()
        })
        .await
    }

    pub(super) async fn delete_device(
        &self,
        device_id: DeviceId,
        end: &sid_core::models::SessionEnd,
        ctx: MutationContext,
    ) -> SidResult<Vec<sid_core::models::Session>> {
        let end = end.clone();
        self.transaction(move |tx| {
            let mut ctx = ctx.clone();
            // The sessions bound to the device end with it, with the sessions
            // they authenticated.
            let sessions = super::session::end_device_sessions(tx, device_id, &end, &mut ctx)?;
            // The device's key is revoked with it: it no longer counts as an
            // enrolled key, and the binding stays as its record.
            tx.run(
                "MATCH (a:SidDeviceAttestation) WHERE a.device_id = $id AND a.status <> 'revoked'
                 SET a.status = 'revoked', a.revoked_at = $now, a.updated_at = $now",
                Params::default()
                    .with("id", bin(device_id.as_bytes()))
                    .with("now", time(Timestamp::now())),
            )?;
            tx.run(
                "MATCH (d:SidDevice) WHERE d.id = $id DETACH DELETE d",
                Params::default().with("id", bin(device_id.as_bytes())),
            )?;
            super::finalize(tx, &format!("device:{device_id}"), ctx)?;
            Ok(super::Decision::Commit(sessions))
        })
        .await
    }

    pub(super) async fn get_device_by_fingerprint(
        &self,
        profile: ProfileId,
        fingerprint_hash: &str,
    ) -> SidResult<Option<Device>> {
        let fingerprint_hash = fingerprint_hash.to_owned();
        self.read(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (d:SidDevice) WHERE d.profile_id = $id AND d.fingerprint_hash = $hash
                     RETURN {DEVICE}"
                ),
                Params::default()
                    .with("id", bin(profile.as_bytes()))
                    .with("hash", Value::String(fingerprint_hash.clone())),
            )?;
            rows.first().map(device).transpose()
        })
        .await
    }

    // === Attestations ===

    pub(super) async fn import_device_attestation(
        &self,
        attestation: &DeviceAttestation,
        key_thumbprint: &str,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let restored = attestation.clone();
        let key_thumbprint = key_thumbprint.to_owned();
        let device_id = restored.device_id;
        self.transaction(move |tx| {
            // The device is claimed for the binding created under it: its
            // removal, which takes its bindings, conflicts with this.
            let rows = tx.run(
                "MATCH (d:SidDevice) WHERE d.id = $id RETURN id(d) AS node, d.profile_id AS profile_id",
                Params::default().with("id", bin(device_id.as_bytes())),
            )?;
            if !claim_first(tx, &rows)? {
                return Err(SidError::NotFound(format!("device {device_id}")));
            }
            if id(&rows[0], "profile_id", ProfileId::from_slice)? != restored.profile_id {
                return Err(SidError::Conflict(format!(
                    "device {device_id} is another profile's"
                )));
            }
            if let Some(stored) =
                attestations_where(tx, "a.device_id = $value", bin(device_id.as_bytes()))?.pop()
            {
                return if stored == restored {
                    Ok(Decision::Abandon(false))
                } else {
                    Err(SidError::Conflict(format!(
                        "device {device_id} has another key binding"
                    )))
                };
            }
            insert_attestation(tx, &restored, &key_thumbprint)?;
            finalize(tx, &format!("device_attestation:{device_id}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn commit_device_enrollment(
        &self,
        enrollment: &DeviceEnrollment,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let enrollment = enrollment.clone();
        let device_id = enrollment.target.device();
        // A retry of a finish that committed is answered by its outcome
        // before anything it changed is judged again.
        let mut ctx = ctx;
        let operation = ctx.operation.take();
        self.mutate(format!("device_attestation:{device_id}"), ctx, move |tx| {
            if let Some(operation) = &operation {
                super::operation::record(tx, operation)?;
            }
            // The owner's turn, which a sign-in storing a session takes too:
            // an enrollment and a session of the same key conflict, so
            // whichever commits second sees the other.
            tx.run(
                "MATCH (p:SidProfile) WHERE p.id = $id
                 SET p.session_turn = coalesce(p.session_turn, 0) + 1",
                Params::default().with("id", super::profile::profile_value(enrollment.profile_id)),
            )?;
            // The acting sign-in (`ctx.fence`) is held when the mutation
            // finalizes. The target as the ceremony found it; the binding node is
            // written below, so a concurrent change of it conflicts.
            let binding =
                attestations_where(tx, "a.device_id = $value", bin(device_id.as_bytes()))?.pop();
            let changed =
                || SidError::Conflict("the device's key changed since the ceremony started".into());
            match &enrollment.target {
                EnrollmentTarget::NewDevice(device) => {
                    if device.profile_id != enrollment.profile_id {
                        return Err(SidError::Validation("device of another profile".into()));
                    }
                    create(tx, device)?;
                }
                EnrollmentTarget::ExistingDevice { revoked, .. } => {
                    owned_device(tx, device_id, enrollment.profile_id)?;
                    let unchanged = match (&binding, revoked) {
                        (None, None) => true,
                        (Some(stored), Some(expected)) => {
                            stored.id == *expected && stored.status.as_str() == "revoked"
                        }
                        _ => false,
                    };
                    if !unchanged {
                        return Err(changed());
                    }
                }
                EnrollmentTarget::Rotation {
                    current,
                    current_key,
                    ..
                } => {
                    owned_device(tx, device_id, enrollment.profile_id)?;
                    let unchanged = binding.as_ref().is_some_and(|stored| {
                        stored.id == *current
                            && stored.status.as_str() != "revoked"
                            && &stored.public_jwk == current_key
                    });
                    if !unchanged {
                        return Err(changed());
                    }
                }
            }

            // The new binding over the old one; the device is
            // hardware-attested only by verified hardware evidence.
            tx.run(
                "MATCH (a:SidDeviceAttestation) WHERE a.device_id = $id DETACH DELETE a",
                Params::default().with("id", bin(device_id.as_bytes())),
            )?;
            let mut attestation = enrollment.attestation.clone();
            attestation.device_id = device_id;
            attestation.profile_id = enrollment.profile_id;
            insert_attestation(tx, &attestation, &enrollment.key_thumbprint)?;
            tx.run(
                "MATCH (d:SidDevice) WHERE d.id = $id SET d.hardware_attested = $attested",
                Params::default()
                    .with("id", bin(device_id.as_bytes()))
                    .with(
                        "attested",
                        Value::Bool(
                            attestation.status == AttestationStatus::Verified
                                && attestation.is_hardware_backed(),
                        ),
                    ),
            )?;
            // The owner's sessions whose live application key is the proven
            // key, and that no device holds, are this device's from now on:
            // unless another live binding of the owner holds the same key,
            // when the key does not tell which device signed in.
            let holders = tx.run(
                "MATCH (a:SidDeviceAttestation)
                 WHERE a.profile_id = $profile AND a.key_thumbprint = $jkt
                   AND a.status <> 'revoked'
                 RETURN a.id AS id",
                Params::default()
                    .with("profile", bin(enrollment.profile_id.as_bytes()))
                    .with("jkt", Value::String(enrollment.key_thumbprint.clone())),
            )?;
            if holders.len() != 1 {
                return Ok(());
            }
            let generations = tx.run(
                "MATCH (g:SidNativeGeneration) WHERE g.key_jkt = $jkt
                 RETURN g.session_id AS session_id, g.successor_id AS successor_id,
                        g.expires_at AS expires_at",
                Params::default().with("jkt", Value::String(enrollment.key_thumbprint.clone())),
            )?;
            let now = jiff::Timestamp::now();
            for row in &generations {
                if super::get_opt_uuid(row, "successor_id")?.is_some()
                    || super::get_time(row, "expires_at")? <= now
                {
                    continue;
                }
                let session: sid_core::models::SessionId = super::get_id(row, "session_id")?;
                tx.run(
                    "MATCH (s:SidSession) WHERE s.id = $session AND s.profile_id = $profile
                       AND s.device_id IS NULL
                     SET s.device_id = $device",
                    Params::default()
                        .with("session", super::session::session_value(session))
                        .with(
                            "profile",
                            super::profile::profile_value(enrollment.profile_id),
                        )
                        .with("device", super::uuid(device_id.as_uuid())),
                )?;
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn revoke_device_attestation(
        &self,
        device_id: DeviceId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.transaction(move |tx| {
            let now = time(Timestamp::now());
            let rows = tx.run(
                "MATCH (a:SidDeviceAttestation) WHERE a.device_id = $id AND a.status <> 'revoked'
                 SET a.status = 'revoked', a.revoked_at = $now, a.updated_at = $now
                 RETURN a.id AS id",
                Params::default()
                    .with("id", bin(device_id.as_bytes()))
                    .with("now", now),
            )?;
            if rows.is_empty() {
                return Ok(Decision::Abandon(false));
            }
            // A revoked key no longer attests anything about the device.
            tx.run(
                "MATCH (d:SidDevice) WHERE d.id = $id SET d.hardware_attested = false",
                Params::default().with("id", bin(device_id.as_bytes())),
            )?;
            finalize(tx, &format!("device_attestation:{device_id}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn get_device_attestation(
        &self,
        id: DeviceAttestationId,
    ) -> SidResult<Option<DeviceAttestation>> {
        self.read(move |tx| Ok(attestations_where(tx, "a.id = $value", bin(id.as_bytes()))?.pop()))
            .await
    }

    pub(super) async fn get_device_attestation_by_device_id(
        &self,
        device_id: DeviceId,
    ) -> SidResult<Option<DeviceAttestation>> {
        self.read(move |tx| {
            Ok(attestations_where(tx, "a.device_id = $value", bin(device_id.as_bytes()))?.pop())
        })
        .await
    }

    pub(super) async fn list_device_attestations_by_profile(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<DeviceAttestation>> {
        self.read(move |tx| {
            let all = attestations_where(tx, "a.profile_id = $value", bin(profile.as_bytes()))?;
            // Newest first.
            Ok(super::sorted_page(
                all,
                |a| {
                    (
                        std::cmp::Reverse(a.created_at),
                        std::cmp::Reverse(*a.id.as_uuid()),
                    )
                },
                0,
                u64::MAX,
            ))
        })
        .await
    }

    pub(super) async fn delete_device_attestation(
        &self,
        device_id: DeviceId,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.mutate(format!("device_attestation:{device_id}"), ctx, move |tx| {
            tx.run(
                "MATCH (a:SidDeviceAttestation) WHERE a.device_id = $id DETACH DELETE a",
                Params::default().with("id", bin(device_id.as_bytes())),
            )?;
            Ok(())
        })
        .await
    }

    // === Device authorization ===

    pub(super) async fn create_device_auth_code(
        &self,
        c: &DeviceAuthorizationCode,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let c = c.clone();
        self.mutate(format!("device_auth:{}", c.id.0), ctx, move |tx| {
            // The project is claimed: its deletion removes the authorizations
            // it reads. The resource is only referenced and only held.
            for (label, value, what, claim) in [
                ("SidProject", bin(c.project_id.as_bytes()), "project", true),
                (
                    "SidResource",
                    bin(c.resource.as_bytes()),
                    "protected resource",
                    false,
                ),
            ] {
                let held = tx.run(
                    &format!("MATCH (n:{label}) WHERE n.id = $id RETURN id(n) AS node"),
                    Params::default().with("id", value),
                )?;
                let present = if claim {
                    claim_first(tx, &held)?
                } else {
                    hold_first(tx, &held)?
                };
                if !present {
                    return Err(SidError::NotFound(format!("the device request's {what}")));
                }
            }
            if auth_where(tx, "c.id = $value", uuid(&c.id.0))?.is_some() {
                return Err(SidError::Conflict(
                    "device authorization already exists".into(),
                ));
            }
            tx.run(
                "CREATE (c:SidDeviceAuth {id: $id, client_id: $client_id,
                    device_code_hash: $device_code_hash, user_code: $user_code, scope: $scope,
                    resource_id: $resource_id, status: $status, authorized_by: $authorized_by,
                    project_id: $project_id, interval_secs: $interval, created_at: $created_at,
                    expires_at: $expires_at, authorized_at: $authorized_at,
                    last_polled_at: $last_polled_at, redeemed_session_id: $redeemed,
                    authorizing_session_id: $authorizing, authenticated_at: $authenticated_at,
                    amr: $amr, assurance_level: $assurance_level,
                    elevation_level: $elevation_level, elevation_until: $elevation_until,
                    external_sign_in: $external_sign_in, own_use: $own_use})",
                super::session::grant_authentication_params(
                    Params::default(),
                    c.authorized_with.as_ref(),
                )?
                .with("own_use", super::session::own_use_value(c.own_use))
                .with("id", uuid(&c.id.0))
                .with("client_id", Value::String(c.client_id.clone()))
                .with(
                    "device_code_hash",
                    Value::Binary(c.device_code_hash.clone()),
                )
                .with("user_code", Value::String(c.user_code.clone()))
                .with("scope", opt_text(c.scope.as_deref()))
                .with("resource_id", bin(c.resource.as_bytes()))
                .with("status", Value::String(c.status.as_str().into()))
                .with(
                    "authorized_by",
                    c.authorized_by.map_or(Value::Null, |p| bin(p.as_bytes())),
                )
                .with("project_id", bin(c.project_id.as_bytes()))
                .with("interval", Value::Int(i64::from(c.interval)))
                .with("created_at", time(c.created_at))
                .with("expires_at", time(c.expires_at))
                .with("authorized_at", opt_time(c.authorized_at))
                .with("last_polled_at", opt_time(c.last_polled_at))
                .with(
                    "redeemed",
                    c.redeemed_session_id
                        .map_or(Value::Null, |s| bin(s.as_bytes())),
                ),
            )?;
            Ok(())
        })
        .await
    }

    pub(super) async fn get_device_auth_by_device_code_hash(
        &self,
        device_code_hash: &[u8],
    ) -> SidResult<Option<DeviceAuthorizationCode>> {
        let hash = device_code_hash.to_vec();
        self.read(move |tx| {
            auth_where(
                tx,
                "c.device_code_hash = $value",
                Value::Binary(hash.clone()),
            )
        })
        .await
    }

    pub(super) async fn get_device_auth_by_user_code(
        &self,
        user_code: &str,
    ) -> SidResult<Option<DeviceAuthorizationCode>> {
        let user_code = user_code.to_owned();
        self.read(move |tx| {
            auth_where(tx, "c.user_code = $value", Value::String(user_code.clone()))
        })
        .await
    }

    pub(super) async fn export_device_auth_codes(&self) -> SidResult<Vec<DeviceAuthorizationCode>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (c:SidDeviceAuth) RETURN {AUTH}"),
                Params::default(),
            )?;
            let mut codes = rows
                .iter()
                .map(|row| auth(tx, row))
                .collect::<SidResult<Vec<_>>>()?;
            codes.sort_by_key(|c| c.id.0);
            Ok(codes)
        })
        .await
    }

    pub(super) async fn decide_device_auth(
        &self,
        id: DeviceAuthCodeId,
        decision: DeviceAuthDecision,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.transaction(move |tx| {
            let now = Timestamp::now();
            let pending = auth_where(tx, "c.id = $value", uuid(&id.0))?
                .is_some_and(|c| c.status == DeviceAuthStatus::Pending && c.expires_at > now);
            if !pending {
                return Ok(Decision::Abandon(false));
            }
            let (status, by, at, authentication, own_use) = match &decision {
                DeviceAuthDecision::Authorize {
                    profile,
                    authentication,
                    own_use,
                } => (
                    "authorized",
                    bin(profile.as_bytes()),
                    time(now),
                    Some(authentication),
                    *own_use,
                ),
                DeviceAuthDecision::Deny => ("denied", Value::Null, Value::Null, None, None),
            };
            tx.run(
                "MATCH (c:SidDeviceAuth) WHERE c.id = $id AND c.status = 'pending'
                 SET c.status = $status, c.authorized_by = $by, c.authorized_at = $at,
                     c.authorizing_session_id = $authorizing,
                     c.authenticated_at = $authenticated_at, c.amr = $amr,
                     c.assurance_level = $assurance_level,
                     c.elevation_level = $elevation_level,
                     c.elevation_until = $elevation_until,
                     c.external_sign_in = $external_sign_in, c.own_use = $own_use",
                super::session::grant_authentication_params(
                    Params::default()
                        .with("own_use", super::session::own_use_value(own_use))
                        .with("id", uuid(&id.0))
                        .with("status", Value::String(status.into()))
                        .with("by", by)
                        .with("at", at),
                    authentication,
                )?,
            )?;
            finalize(tx, &format!("device_auth:{}", id.0), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn record_device_poll(
        &self,
        id: DeviceAuthCodeId,
        ctx: MutationContext,
    ) -> SidResult<DevicePoll> {
        self.transaction(move |tx| {
            // Concurrent polls write this node: each sees the previous one's
            // time.
            let c = auth_where(tx, "c.id = $value", uuid(&id.0))?
                .ok_or_else(|| SidError::NotFound(format!("device authorization {}", id.0)))?;
            let now = Timestamp::now();
            let too_soon = c.last_polled_at.is_some_and(|t| {
                now.duration_since(t) < jiff::SignedDuration::from_secs(c.interval.into())
            });
            let (poll, interval) = if too_soon {
                let grown = c
                    .interval
                    .checked_add(SLOW_DOWN_STEP_SECS)
                    .ok_or_else(|| SidError::Storage("device poll interval overflow".into()))?;
                (DevicePoll::SlowDown, grown)
            } else {
                (DevicePoll::Allowed, c.interval)
            };
            tx.run(
                "MATCH (c:SidDeviceAuth) WHERE c.id = $id
                 SET c.last_polled_at = $now, c.interval_secs = $interval",
                Params::default()
                    .with("id", uuid(&id.0))
                    .with("now", time(now))
                    .with("interval", Value::Int(i64::from(interval))),
            )?;
            finalize(tx, &format!("device_auth:{}", id.0), ctx.clone())?;
            Ok(Decision::Commit(poll))
        })
        .await
    }

    pub(super) async fn redeem_device_code(
        &self,
        device_code_hash: &[u8],
        session: &Session,
        refresh_token: &RefreshToken,
        ctx: MutationContext,
    ) -> SidResult<DeviceCodeRedemption> {
        let (hash, session, refresh_token) = (
            device_code_hash.to_vec(),
            session.clone(),
            refresh_token.clone(),
        );
        self.transaction(move |tx| {
            let Some(c) = auth_where(
                tx,
                "c.device_code_hash = $value",
                Value::Binary(hash.clone()),
            )?
            else {
                return Ok(Decision::Abandon(DeviceCodeRedemption::NotAuthorized));
            };
            if c.status == DeviceAuthStatus::Redeemed {
                return Ok(Decision::Abandon(DeviceCodeRedemption::AlreadyRedeemed {
                    session_id: c.redeemed_session_id,
                }));
            }
            if c.status != DeviceAuthStatus::Authorized || c.expires_at <= Timestamp::now() {
                return Ok(Decision::Abandon(DeviceCodeRedemption::NotAuthorized));
            }
            // A sign-out of the approving session either came first, leaving
            // the device nothing to redeem, or conflicts with this commit.
            if let Some(approver) = session.authenticated_by
                && !super::session::claim_session(tx, approver)?
            {
                return Err(SidError::NotFound(
                    "the session that approved the device ended".into(),
                ));
            }
            super::session::insert(tx, &session)?;
            // Written at the authorized status: of concurrent redemptions one
            // commits, the others run again and find it redeemed.
            tx.run(
                "MATCH (c:SidDeviceAuth) WHERE c.id = $id AND c.status = 'authorized'
                 SET c.status = 'redeemed', c.redeemed_session_id = $session",
                Params::default()
                    .with("id", uuid(&c.id.0))
                    .with("session", bin(session.id.as_bytes())),
            )?;
            super::session::insert_token(tx, &refresh_token)?;
            finalize(tx, &format!("session:{}", session.id), ctx.clone())?;
            Ok(Decision::Commit(DeviceCodeRedemption::Redeemed))
        })
        .await
    }

    pub(super) async fn cleanup_expired_device_auth_codes(
        &self,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        self.transaction(move |tx| {
            let rows = tx.run(
                "MATCH (c:SidDeviceAuth) WHERE c.expires_at < $now AND c.status = 'pending'
                 DETACH DELETE c RETURN count(*) AS n",
                Params::default().with("now", time(Timestamp::now())),
            )?;
            let removed = super::get_count(&rows)?;
            // Nothing expired and nothing owed: no action to record.
            if removed == 0 && ctx.work.is_empty() {
                return Ok(Decision::Abandon(0));
            }
            finalize(tx, "device_auth:cleanup", ctx.clone())?;
            Ok(Decision::Commit(removed))
        })
        .await
    }
}
