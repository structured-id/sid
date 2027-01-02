// SPDX-License-Identifier: AGPL-3.0-only
//! Sessions, refresh tokens, authorization codes and native session
//! generations in CoordiNode.
//!
//! A session created under the profile's limit writes the profile's
//! `session_turn`: concurrent sign-ins of one profile meet there, so the
//! count they evict by is exact, and a status change committed meanwhile
//! conflicts with them, so a suspended account gets no session. What a
//! sign-in proved (a credential, an assignment) is held for the commit.
//! Redeeming a code, rotating a refresh token or a native generation
//! writes its node: of concurrent attempts one commits, the others run
//! again on what it left. Ending a session takes the sessions it
//! authenticated, its refresh tokens, its codes and its native generations
//! with it.

use coordinode_core::graph::types::Value;
use jiff::Timestamp;
use sid_core::models::own_use::OwnUse;
use sid_core::models::session::{Elevation, SECOND_FACTOR_SCOPE};
use sid_core::models::{
    ApplicationSessionReport, AuthCodeRedemption, AuthLevel, AuthorizationCode, BrowserCsrfToken,
    BrowserSecretHash, Credential, GrantAuthentication, IssuedSessionState, IssuedSubject,
    MutationContext, NativeExchange, NativeGeneration, NativeGenerationState, NativePresented,
    NativeRotation, NativeRotationDecision, NativeRotationOutcome, ProfileId,
    REPORT_KEPT_AFTER_EXPIRY, RefreshToken, ReportOutcome, ReportWrite, ReportedApplicationSession,
    ReportedState, RevocationReason, Session, SessionAuthentication, SessionEnd, SessionGrants,
    SessionId, SignInProof, StoredNativeGeneration, StoredReport,
};
use sid_core::{Error as SidError, Result as SidResult};
use uuid::Uuid;

use super::audit::{ip_of, ip_value};
use super::{
    CoordinodeBackend, Decision, Params, Row, Statements, claim_first, finalize, get_bool,
    get_bytes, get_count, get_id, get_int, get_opt_bytes, get_opt_id, get_opt_text, get_opt_time,
    get_opt_uuid, get_parsed, get_text, get_texts, get_time, get_uuid, opt_text, opt_time,
    opt_uuid, profile::profile_value, texts, time, uuid,
};

const SESSION: &str = "s.id AS id, s.profile_id AS profile_id, s.client_id AS client_id,
    s.user_agent_fingerprint AS user_agent_fingerprint, s.device_id AS device_id, s.ip AS ip, s.user_agent AS user_agent, s.scopes AS scopes,
    s.assurance_level AS assurance_level, s.elevation_level AS elevation_level,
    s.elevation_until AS elevation_until, s.is_provisional AS is_provisional,
    s.passkey_prompt AS passkey_prompt, s.authenticated_at AS authenticated_at, s.amr AS amr,
    s.policy_grace AS policy_grace, s.grace_deadline AS grace_deadline,
    s.created_at AS created_at, s.expires_at AS expires_at,
    s.last_activity_at AS last_activity_at, s.browser_secret_hash AS browser_secret_hash,
    s.browser_csrf AS browser_csrf, s.authenticated_by AS authenticated_by,
    s.issuer_id AS issuer_id, s.issued_sub AS issued_sub,
    s.external_sign_in AS external_sign_in, s.own_use AS own_use,
    s.invitation AS invitation";

const TOKEN: &str = "t.id AS id, t.token_hash AS token_hash, t.session_id AS session_id,
    t.profile_id AS profile_id, t.client_id AS client_id, t.scopes AS scopes,
    t.resource_id AS resource_id, t.expires_at AS expires_at, t.created_at AS created_at,
    t.revoked AS revoked, t.replaced_by AS replaced_by, t.family_id AS family_id,
    t.grace_expires_at AS grace_expires_at, t.dpop_jkt AS dpop_jkt";

const CODE: &str = "a.code_hash AS code_hash, a.profile_id AS profile_id,
    a.client_id AS client_id, a.redirect_uri AS redirect_uri, a.scopes AS scopes,
    a.resource_id AS resource_id, a.code_challenge AS code_challenge, a.nonce AS nonce,
    a.authorizing_session_id AS authorizing_session_id, a.authenticated_at AS authenticated_at,
    a.amr AS amr, a.assurance_level AS assurance_level, a.elevation_level AS elevation_level,
    a.elevation_until AS elevation_until, a.expires_at AS expires_at,
    a.created_at AS created_at, a.used AS used, a.session_id AS session_id,
    a.presentation AS presentation, a.issuer_site_certificate AS issuer_site_certificate,
    a.issuer_site_chain AS issuer_site_chain, a.external_sign_in AS external_sign_in,
    a.own_use AS own_use, a.invitation_confirmation AS invitation_confirmation,
    a.invitation AS invitation";

const GENERATION: &str = "g.id AS id, g.session_id AS session_id, g.key_jkt AS key_jkt,
    g.expires_at AS expires_at, g.created_at AS created_at, g.exchange AS exchange,
    g.successor_id AS successor_id, g.redeliver_until AS redeliver_until, g.sealed AS sealed";

const REPORTED: &str = "r.session_id AS session_id, r.client_id AS client_id,
    r.application_session AS application_session, r.profile_id AS profile_id,
    r.state AS state, r.observed_at AS observed_at, r.received_at AS received_at,
    r.session_expires_at AS session_expires_at";

pub(super) fn session_value(id: SessionId) -> Value {
    uuid(id.as_uuid())
}

/// A report's stored state: 1 signed in, 2 signed out.
fn reported_state_code(state: ReportedState) -> i64 {
    match state {
        ReportedState::SignedIn => 1,
        ReportedState::SignedOut => 2,
    }
}

fn reported(row: &Row) -> SidResult<ReportedApplicationSession<ProfileId>> {
    Ok(ReportedApplicationSession {
        session_id: get_id(row, "session_id")?,
        owner: get_id(row, "profile_id")?,
        client_id: get_text(row, "client_id")?,
        application_session: get_text(row, "application_session")?,
        state: match get_int(row, "state")? {
            1 => ReportedState::SignedIn,
            2 => ReportedState::SignedOut,
            other => {
                return Err(SidError::Storage(format!(
                    "reported application session state {other}"
                )));
            }
        },
        observed_at: get_time(row, "observed_at")?,
        received_at: get_time(row, "received_at")?,
        session_expires_at: get_time(row, "session_expires_at")?,
    })
}

/// A stored assurance level; an unknown one is an error, never `Basic`.
fn level(row: &Row, name: &str) -> SidResult<AuthLevel> {
    let value = get_text(row, name)?;
    AuthLevel::from_acr_value(&value)
        .ok_or_else(|| SidError::Storage(format!("{name}: unknown level {value}")))
}

/// The step-up stored in `elevation_level` / `elevation_until`: both or
/// neither.
fn elevation(row: &Row) -> SidResult<Option<Elevation>> {
    match (
        get_opt_text(row, "elevation_level")?,
        get_opt_time(row, "elevation_until")?,
    ) {
        (Some(_), Some(until)) => Ok(Some(Elevation {
            level: level(row, "elevation_level")?,
            until,
        })),
        (None, None) => Ok(None),
        _ => Err(SidError::Storage(
            "elevation level and time must be stored together".into(),
        )),
    }
}

/// Refuse levels a grant cannot hold: its own level is `Basic` or
/// `Standard`, a step-up is `Elevated` or `Critical` and lapses.
fn check_levels(assurance: AuthLevel, elevation: Option<Elevation>) -> SidResult<()> {
    if assurance > AuthLevel::Standard {
        return Err(SidError::Validation(format!(
            "a session's own level is basic or standard, not {}",
            assurance.as_str()
        )));
    }
    if elevation.is_some_and(|e| e.level < AuthLevel::Elevated) {
        return Err(SidError::Validation(
            "a step-up is to elevated or critical".into(),
        ));
    }
    Ok(())
}

fn elevation_params(params: Params, elevation: Option<Elevation>) -> Params {
    params
        .with(
            "elevation_level",
            elevation.map_or(Value::Null, |e| Value::String(e.level.as_str().into())),
        )
        .with("elevation_until", opt_time(elevation.map(|e| e.until)))
}

/// The authentication a grant carries, read from its
/// `authorizing_session_id` through `elevation_until` properties; none when
/// it carries none (a device authorization not yet approved).
pub(super) fn opt_grant_authentication(row: &Row) -> SidResult<Option<GrantAuthentication>> {
    let Some(session) = get_opt_id(row, "authorizing_session_id")? else {
        return Ok(None);
    };
    Ok(Some(GrantAuthentication {
        session,
        authenticated_at: get_time(row, "authenticated_at")?,
        amr: get_texts(row, "amr")?,
        assurance_level: level(row, "assurance_level")?,
        elevation: elevation(row)?,
        external_sign_in: external_sign_in(row)?,
    }))
}

/// The stored external sign-in; an unknown one is an error, never absent.
fn external_sign_in(row: &Row) -> SidResult<Option<sid_core::models::ExternalSignIn>> {
    get_opt_text(row, "external_sign_in")?
        .map(|v| {
            v.parse()
                .map_err(|e: String| SidError::Storage(format!("external_sign_in: {e}")))
        })
        .transpose()
}

/// The stored own-use record; one this version cannot read is an error,
/// never absent.
pub(super) fn own_use(row: &Row) -> SidResult<Option<OwnUse>> {
    super::get_opt_int(row, "own_use")?
        .map(OwnUse::from_stored)
        .transpose()
        .map_err(|e| SidError::Storage(format!("own_use: {e}")))
}

/// An own-use record as a property value.
pub(super) fn own_use_value(value: Option<OwnUse>) -> Value {
    value.map_or(Value::Null, |own| Value::Int(own.stored().into()))
}

/// The external sign-in as a property value.
fn external_sign_in_value(value: Option<sid_core::models::ExternalSignIn>) -> Value {
    value.map_or(Value::Null, |e| Value::String(e.as_str().into()))
}

/// `params` with `authentication` bound as `authorizing`, `authenticated_at`,
/// `amr`, `assurance_level`, `elevation_level`, `elevation_until` and
/// `external_sign_in`, all null without one; levels a grant cannot hold are
/// refused.
pub(super) fn grant_authentication_params(
    params: Params,
    authentication: Option<&GrantAuthentication>,
) -> SidResult<Params> {
    if let Some(a) = authentication {
        check_levels(a.assurance_level, a.elevation)?;
    }
    Ok(elevation_params(
        params
            .with(
                "authorizing",
                authentication.map_or(Value::Null, |a| session_value(a.session)),
            )
            .with(
                "authenticated_at",
                opt_time(authentication.map(|a| a.authenticated_at)),
            )
            .with("amr", authentication.map_or(Value::Null, |a| texts(&a.amr)))
            .with(
                "assurance_level",
                authentication.map_or(Value::Null, |a| {
                    Value::String(a.assurance_level.as_str().into())
                }),
            )
            .with(
                "external_sign_in",
                external_sign_in_value(authentication.and_then(|a| a.external_sign_in)),
            ),
        authentication.and_then(|a| a.elevation),
    ))
}

pub(super) fn session(row: &Row) -> SidResult<Session> {
    Ok(Session {
        id: get_id(row, "id")?,
        profile_id: get_id(row, "profile_id")?,
        client_id: get_opt_text(row, "client_id")?,
        user_agent_fingerprint: get_opt_uuid(row, "user_agent_fingerprint")?,
        device: get_opt_id(row, "device_id")?,
        ip_address: get_opt_bytes(row, "ip")?
            .as_deref()
            .map(ip_of)
            .transpose()?,
        user_agent: get_opt_text(row, "user_agent")?,
        scopes: get_texts(row, "scopes")?,
        assurance_level: level(row, "assurance_level")?,
        elevation: elevation(row)?,
        authenticated_at: get_time(row, "authenticated_at")?,
        amr: get_texts(row, "amr")?,
        is_provisional: get_bool(row, "is_provisional")?,
        passkey_prompt: get_bool(row, "passkey_prompt")?,
        policy_grace: get_bool(row, "policy_grace")?,
        grace_deadline: get_opt_time(row, "grace_deadline")?,
        created_at: get_time(row, "created_at")?,
        expires_at: get_time(row, "expires_at")?,
        last_activity_at: get_opt_time(row, "last_activity_at")?,
        browser_secret_hash: get_opt_bytes(row, "browser_secret_hash")?
            .as_deref()
            .map(BrowserSecretHash::try_from)
            .transpose()?,
        browser_csrf: get_opt_bytes(row, "browser_csrf")?
            .as_deref()
            .map(BrowserCsrfToken::try_from)
            .transpose()?,
        authenticated_by: get_opt_id(row, "authenticated_by")?,
        issued: issued(row)?,
        external_sign_in: external_sign_in(row)?,
        own_use: own_use(row)?,
        invitation: get_opt_id(row, "invitation")?,
    })
}

/// The issuer and subject a session's tokens carried: stored together or not
/// at all.
fn issued(row: &Row) -> SidResult<Option<IssuedSubject>> {
    match (
        get_opt_id(row, "issuer_id")?,
        get_opt_uuid(row, "issued_sub")?,
    ) {
        (Some(issuer_id), Some(sub)) => Ok(Some(IssuedSubject { issuer_id, sub })),
        (None, None) => Ok(None),
        _ => Err(SidError::Storage(
            "a session's issuer and issued subject must be stored together".into(),
        )),
    }
}

/// Store a new session in `tx`; an existing id is `Conflict`.
pub(super) fn insert(tx: &Statements<'_>, session: &Session) -> SidResult<()> {
    check_levels(session.assurance_level, session.elevation)?;
    if get(tx, session.id)?.is_some() {
        return Err(SidError::Conflict("session already exists".into()));
    }
    // Tokens naming a subject go to a client: the SQL engines check the same.
    if session.issued.is_some() && session.client_id.is_none() {
        return Err(SidError::Validation(
            "a session with an issued subject belongs to a client".into(),
        ));
    }
    if session.own_use.is_some() && session.client_id.is_none() {
        return Err(SidError::Validation(
            "a session of own use belongs to a client".into(),
        ));
    }
    // A session binds only to its owner's device as it stands in this
    // transaction: one removed meanwhile is refused, as the SQL engines'
    // foreign key refuses it. The device is claimed, so its removal, which
    // deletes it, conflicts with this commit instead of missing the session.
    if let Some(device) = session.device {
        let owned = tx.run(
            "MATCH (d:SidDevice) WHERE d.id = $id AND d.profile_id = $profile RETURN id(d) AS node",
            Params::default()
                .with("id", Value::Binary(device.as_bytes().to_vec()))
                .with("profile", profile_value(session.profile_id)),
        )?;
        if !claim_first(tx, &owned)? {
            return Err(SidError::NotFound(format!("device {device}")));
        }
    }
    let params = Params::default()
        .with(
            "issuer_id",
            opt_uuid(session.issued.as_ref().map(|i| i.issuer_id.as_uuid())),
        )
        .with(
            "issued_sub",
            opt_uuid(session.issued.as_ref().map(|i| &i.sub)),
        )
        .with("id", session_value(session.id))
        .with("profile_id", profile_value(session.profile_id))
        .with("client_id", opt_text(session.client_id.as_deref()))
        .with(
            "user_agent_fingerprint",
            opt_uuid(session.user_agent_fingerprint.as_ref()),
        )
        .with(
            "device_id",
            opt_uuid(session.device.as_ref().map(|d| d.as_uuid())),
        )
        .with("ip", session.ip_address.map_or(Value::Null, ip_value))
        .with("user_agent", opt_text(session.user_agent.as_deref()))
        .with("scopes", texts(&session.scopes))
        .with(
            "assurance_level",
            Value::String(session.assurance_level.as_str().into()),
        )
        .with("is_provisional", Value::Bool(session.is_provisional))
        .with("passkey_prompt", Value::Bool(session.passkey_prompt))
        .with("authenticated_at", time(session.authenticated_at))
        .with("amr", texts(&session.amr))
        .with("policy_grace", Value::Bool(session.policy_grace))
        .with("grace_deadline", opt_time(session.grace_deadline))
        .with("created_at", time(session.created_at))
        .with("expires_at", time(session.expires_at))
        .with("last_activity_at", opt_time(session.last_activity_at))
        .with(
            "browser_secret_hash",
            session
                .browser_secret_hash
                .map_or(Value::Null, |h| Value::Binary(h.as_bytes().to_vec())),
        )
        .with(
            "browser_csrf",
            session
                .browser_csrf
                .map_or(Value::Null, |t| Value::Binary(t.as_bytes().to_vec())),
        )
        .with(
            "authenticated_by",
            opt_uuid(session.authenticated_by.as_ref().map(|s| s.as_uuid())),
        )
        .with(
            "external_sign_in",
            external_sign_in_value(session.external_sign_in),
        )
        .with("own_use", own_use_value(session.own_use))
        .with(
            "invitation",
            opt_uuid(session.invitation.as_ref().map(|i| i.as_uuid())),
        );
    tx.run(
        "CREATE (s:SidSession {id: $id, profile_id: $profile_id, client_id: $client_id,
            user_agent_fingerprint: $user_agent_fingerprint, device_id: $device_id, ip: $ip, user_agent: $user_agent, scopes: $scopes,
            assurance_level: $assurance_level, elevation_level: $elevation_level,
            elevation_until: $elevation_until, is_provisional: $is_provisional,
            passkey_prompt: $passkey_prompt, authenticated_at: $authenticated_at, amr: $amr,
            policy_grace: $policy_grace, grace_deadline: $grace_deadline,
            created_at: $created_at, expires_at: $expires_at,
            last_activity_at: $last_activity_at, browser_secret_hash: $browser_secret_hash,
            browser_csrf: $browser_csrf, authenticated_by: $authenticated_by,
            issuer_id: $issuer_id, issued_sub: $issued_sub,
            external_sign_in: $external_sign_in, own_use: $own_use,
            invitation: $invitation})",
        elevation_params(params, session.elevation),
    )?;
    Ok(())
}

fn get(tx: &Statements<'_>, id: SessionId) -> SidResult<Option<Session>> {
    let rows = tx.run(
        &format!("MATCH (s:SidSession) WHERE s.id = $id RETURN {SESSION}"),
        Params::default().with("id", session_value(id)),
    )?;
    rows.first().map(session).transpose()
}

/// Delete what a session owns along with it: its refresh tokens, the codes
/// it authorized and its native generations with their credentials.
fn delete_owned(tx: &Statements<'_>, id: SessionId) -> SidResult<()> {
    let params = || Params::default().with("id", session_value(id));
    let generations = tx.run(
        "MATCH (g:SidNativeGeneration) WHERE g.session_id = $id RETURN g.id AS id",
        params(),
    )?;
    for row in &generations {
        tx.run(
            "MATCH (c:SidNativeCredential) WHERE c.generation_id = $generation DETACH DELETE c",
            Params::default().with("generation", Value::Binary(get_bytes(row, "id")?)),
        )?;
    }
    for query in [
        "MATCH (g:SidNativeGeneration) WHERE g.session_id = $id DETACH DELETE g",
        "MATCH (t:SidRefreshToken) WHERE t.session_id = $id DETACH DELETE t",
        "MATCH (a:SidAuthCode) WHERE a.authorizing_session_id = $id DETACH DELETE a",
        "MATCH (o:SidAuthorizationOperation) WHERE o.session_id = $id DETACH DELETE o",
    ] {
        tx.run(query, params())?;
    }
    Ok(())
}

/// How long an ended session's activity is kept for the day's peak.
const INTERVAL_KEPT: jiff::SignedDuration = jiff::SignedDuration::from_hours(48);

/// Delete stored `session` and what it owns in `tx`, keeping when it was
/// active for the day's peak of concurrent sessions: no identity, secret or
/// address, only its start and end.
fn drop_session(tx: &Statements<'_>, session: &Session) -> SidResult<()> {
    let now = Timestamp::now();
    let ended = session.expires_at.min(now);
    if ended > now - INTERVAL_KEPT {
        tx.run(
            "CREATE (:SidSessionInterval {started_at: $started, ended_at: $ended})",
            Params::default()
                .with("started", time(session.created_at))
                .with("ended", time(ended)),
        )?;
    }
    delete_owned(tx, session.id)?;
    tx.run(
        "MATCH (s:SidSession) WHERE s.id = $id DETACH DELETE s",
        Params::default().with("id", session_value(session.id)),
    )?;
    Ok(())
}

/// Delete session `id` and the sessions it authenticated, with what they
/// own, in `tx`; returns every session ended.
fn end_with_dependents(tx: &Statements<'_>, id: SessionId) -> SidResult<Vec<Session>> {
    let mut ended = Vec::new();
    for property in ["id", "authenticated_by"] {
        let rows = tx.run(
            &format!("MATCH (s:SidSession) WHERE s.{property} = $id RETURN {SESSION}"),
            Params::default().with("id", session_value(id)),
        )?;
        for row in &rows {
            ended.push(session(row)?);
        }
    }
    for session in &ended {
        drop_session(tx, session)?;
    }
    Ok(ended)
}

/// Drop the push subscriptions `ended` set, when `end` ends them, and add to
/// `work` what each of `ended` owes. A relying party's logout is
/// tried as often as its client is set to when the session ends: each
/// distinct client of the sessions owing a logout is read once in `tx`, and
/// nothing is read when none owes one. A failed read fails the end; it is
/// never taken for the default.
fn owe_ends(
    tx: &Statements<'_>,
    end: &SessionEnd,
    ended: &[Session],
    work: &mut Vec<sid_core::models::NewWork>,
) -> SidResult<()> {
    super::push_subscription::drop_of_ended(tx, end, ended)?;
    let mut clients: Vec<&str> = ended
        .iter()
        .filter(|session| session.issued.is_some())
        .filter_map(|session| session.client_id.as_deref())
        .collect();
    clients.sort_unstable();
    clients.dedup();
    let mut retries = sid_core::models::LogoutRetriesByClient::new();
    for client in clients {
        let rows = tx.run(
            "MATCH (c:SidClient) WHERE c.client_id = $id
             RETURN c.backchannel_logout_retries AS retries",
            Params::default().with("id", Value::String(client.to_owned())),
        )?;
        if let Some(row) = rows.first() {
            retries.insert(
                client.to_owned(),
                super::registry::logout_retries(get_int(row, "retries")?)?,
            );
        }
    }
    for session in ended {
        work.extend(end.owed_by(session, &retries));
    }
    Ok(())
}

/// End every session of `profile`, adding what each owes under `end` to
/// `ctx`; returns them.
pub(super) fn end_profile_sessions(
    tx: &Statements<'_>,
    profile: ProfileId,
    end: &SessionEnd,
    ctx: &mut MutationContext,
) -> SidResult<Vec<Session>> {
    let sessions = profile_sessions(tx, profile)?;
    for ended in &sessions {
        drop_session(tx, ended)?;
    }
    super::push_subscription::drop_of_profile(tx, end, profile)?;
    owe_ends(tx, end, &sessions, &mut ctx.work)?;
    Ok(sessions)
}

/// End every session issued to `client` (every session when `None`), adding
/// what each owes under `end` to `ctx`; returns them.
pub(super) fn end_client_sessions(
    tx: &Statements<'_>,
    client: Option<&str>,
    end: &SessionEnd,
    ctx: &mut MutationContext,
) -> SidResult<Vec<Session>> {
    let rows = match client {
        Some(client) => tx.run(
            &format!("MATCH (s:SidSession) WHERE s.client_id = $client RETURN {SESSION}"),
            Params::default().with("client", Value::String(client.to_owned())),
        )?,
        None => tx.run(
            &format!("MATCH (s:SidSession) RETURN {SESSION}"),
            Params::default(),
        )?,
    };
    let sessions = rows.iter().map(session).collect::<SidResult<Vec<_>>>()?;
    for ended in &sessions {
        drop_session(tx, ended)?;
    }
    owe_ends(tx, end, &sessions, &mut ctx.work)?;
    Ok(sessions)
}

/// End every session bound to `device` and the sessions they authenticated,
/// each kept in the day's activity, adding what each owes under `end` to
/// `ctx`; returns them.
pub(super) fn end_device_sessions(
    tx: &Statements<'_>,
    device: sid_core::models::DeviceId,
    end: &SessionEnd,
    ctx: &mut MutationContext,
) -> SidResult<Vec<Session>> {
    let rows = tx.run(
        "MATCH (s:SidSession) WHERE s.device_id = $device RETURN s.id AS id",
        Params::default().with("device", uuid(device.as_uuid())),
    )?;
    let mut sessions = Vec::new();
    for row in &rows {
        sessions.extend(end_with_dependents(tx, get_id(row, "id")?)?);
    }
    owe_ends(tx, end, &sessions, &mut ctx.work)?;
    Ok(sessions)
}

/// End every session that holds a browser secret; each ended session's owed
/// work is added to `ctx`.
pub(super) fn end_browser_sessions(
    tx: &Statements<'_>,
    end: &SessionEnd,
    ctx: &mut MutationContext,
) -> SidResult<()> {
    let rows = tx.run(
        &format!("MATCH (s:SidSession) WHERE s.browser_secret_hash IS NOT NULL RETURN {SESSION}"),
        Params::default(),
    )?;
    // Each browser session with the application sessions it signed in:
    // access derived from the formerly shared secret ends too.
    let mut ended = Vec::new();
    for browser in rows.iter().map(session).collect::<SidResult<Vec<_>>>()? {
        ended.extend(end_with_dependents(tx, browser.id)?);
    }
    owe_ends(tx, end, &ended, &mut ctx.work)
}

/// Delete everything a deleted profile's sessions held, owing nothing: the
/// account itself is gone.
pub(super) fn delete_profile_grants(tx: &Statements<'_>, profile: ProfileId) -> SidResult<()> {
    for ended in profile_sessions(tx, profile)? {
        drop_session(tx, &ended)?;
    }
    for query in [
        "MATCH (t:SidRefreshToken) WHERE t.profile_id = $profile DETACH DELETE t",
        "MATCH (a:SidAuthCode) WHERE a.profile_id = $profile DETACH DELETE a",
        "MATCH (o:SidAuthorizationOperation) WHERE o.profile_id = $profile DETACH DELETE o",
    ] {
        tx.run(
            query,
            Params::default().with("profile", profile_value(profile)),
        )?;
    }
    Ok(())
}

pub(super) fn profile_sessions(tx: &Statements<'_>, profile: ProfileId) -> SidResult<Vec<Session>> {
    let rows = tx.run(
        &format!("MATCH (s:SidSession) WHERE s.profile_id = $profile RETURN {SESSION}"),
        Params::default().with("profile", profile_value(profile)),
    )?;
    let mut sessions = rows.iter().map(session).collect::<SidResult<Vec<_>>>()?;
    // Newest first, in one total order: ids of one instant by id.
    sessions.sort_by(|a, b| (b.created_at, b.id.as_uuid()).cmp(&(a.created_at, a.id.as_uuid())));
    Ok(sessions)
}

/// Hold what `proof` proved for `profile` for the commit, or refuse.
fn hold_proof(tx: &Statements<'_>, profile: ProfileId, proof: SignInProof<'_>) -> SidResult<()> {
    let (rows, refusal) = match proof {
        SignInProof::Credential(fence) => (
            tx.run(
                "MATCH (c:SidCredential) WHERE c.id = $id AND c.profile_id = $profile
                   AND c.status = 'active' AND c.data = $data
                 RETURN id(c) AS node",
                Params::default()
                    .with("id", uuid(&fence.id.0))
                    .with("profile", profile_value(profile))
                    .with("data", Value::Binary(fence.data.expose().to_vec())),
            )?,
            "the credential the sign-in proved changed before its session",
        ),
        SignInProof::UpstreamLink(link) => {
            let refusal = "the upstream link the sign-in resolved was removed before its session";
            if link.profile != profile {
                return Err(SidError::Fenced(refusal.into()));
            }
            (
                tx.run(
                    "MATCH (i:SidUpstreamIdentity) WHERE i.id = $id AND i.profile_id = $profile
                       AND i.provider_id = $provider AND i.upstream_subject = $subject
                     RETURN id(i) AS node",
                    Params::default()
                        .with("id", uuid(&link.link.0))
                        .with("profile", profile_value(profile))
                        .with("provider", Value::Binary(link.provider.as_bytes().to_vec()))
                        .with("subject", Value::String(link.subject.clone())),
                )?,
                refusal,
            )
        }
        SignInProof::Assignment(_) | SignInProof::Reference { .. } => {
            let Some((fence, kept)) = proof.assignment() else {
                return Err(SidError::Internal(
                    "a sign-in proof without its assignment".into(),
                ));
            };
            if fence.profile != profile {
                return Err(SidError::Fenced(
                    "the assignment the sign-in resolved changed before its session".into(),
                ));
            }
            // The kept snapshot an answer by reference was read from, held
            // for the commit: a write committed meanwhile conflicts.
            if let Some(kept) = kept {
                let rows = tx.run(
                    &format!(
                        "MATCH (d:SidAdmittedDisclosure) WHERE d.profile_id = $id
                         RETURN id(d) AS node, {}",
                        super::admitted_disclosure::FIELDS
                    ),
                    Params::default().with("id", profile_value(profile)),
                )?;
                let current = rows
                    .first()
                    .map(|row| super::admitted_disclosure::kept(row, profile))
                    .transpose()?;
                if current.as_ref() != Some(kept) || !super::hold_first(tx, &rows)? {
                    return Err(SidError::Fenced(
                        "the held answer the sign-in referred to changed before its session".into(),
                    ));
                }
            }
            if !super::principal::hold_assignment(tx, &fence)? {
                return Err(SidError::Fenced(
                    "the assignment the sign-in resolved changed before its session".into(),
                ));
            }
            return Ok(());
        }
    };
    match rows.first() {
        Some(row) if tx.hold(get_int(row, "node")?)? => Ok(()),
        _ => Err(SidError::Fenced(refusal.into())),
    }
}

/// Store `session` for its profile under `max_sessions` (0: unlimited),
/// evicting the oldest counted sessions first, in `tx`.
fn create_limited(
    tx: &Statements<'_>,
    session: &Session,
    max_sessions: u32,
    proved_by: Option<SignInProof<'_>>,
    pending: Option<(SessionId, &SessionEnd, Option<&Credential>)>,
    ctx: &mut MutationContext,
) -> SidResult<Vec<SessionId>> {
    if let Some((_, _, Some(credential))) = pending
        && credential.profile_id != session.profile_id
    {
        return Err(SidError::Internal(
            "a completion binds a credential of another account".into(),
        ));
    }
    // The profile's turn: concurrent sign-ins of one profile and a status
    // change of it conflict here.
    let status = tx.run(
        "MATCH (p:SidProfile) WHERE p.id = $id
         SET p.session_turn = coalesce(p.session_turn, 0) + 1
         RETURN p.status AS status",
        Params::default().with("id", profile_value(session.profile_id)),
    )?;
    let active = sid_core::models::ProfileStatus::Active.as_str();
    if status
        .first()
        .map(|row| get_text(row, "status"))
        .transpose()?
        .as_deref()
        != Some(active)
    {
        return Err(SidError::Fenced(
            "the profile can no longer authenticate".into(),
        ));
    }
    if let Some(proof) = proved_by {
        hold_proof(tx, session.profile_id, proof)?;
    }
    if let Some((pending, end, binds)) = pending {
        let ended = end_with_dependents(tx, pending)?;
        if !ended
            .iter()
            // Only the owner's context still within its time: one that
            // expired after its last read completes nothing.
            .any(|s| s.id == pending && s.profile_id == session.profile_id && !s.is_expired())
        {
            return Err(SidError::Fenced("the pending sign-in has ended".into()));
        }
        owe_ends(tx, end, &ended, &mut ctx.work)?;
        // The credential the completion registers, only with its session.
        if let Some(credential) = binds {
            super::credential::insert(tx, credential)?;
        }
    }
    let mut evicted = Vec::new();
    // A pending second-factor context takes no place, so it evicts nothing.
    if max_sessions > 0 && !session.awaits_second_factor() {
        let now = Timestamp::now();
        let mut counted: Vec<Session> = profile_sessions(tx, session.profile_id)?
            .into_iter()
            .filter(|s| {
                s.expires_at > now
                    && !(s.is_provisional && s.scopes.join(" ") == SECOND_FACTOR_SCOPE)
            })
            .collect();
        counted.sort_by_key(|s| s.created_at);
        // One slot is taken by the new session; under the limit nothing is
        // evicted, so the excess bottoms out at zero by definition.
        let excess = (counted.len() + 1).saturating_sub(max_sessions as usize);
        let end = SessionEnd::new(RevocationReason::SessionLimit, "system");
        let mut ended = Vec::new();
        for oldest in counted.into_iter().take(excess) {
            ended.extend(end_with_dependents(tx, oldest.id)?);
        }
        owe_ends(tx, &end, &ended, &mut ctx.work)?;
        evicted.extend(ended.iter().map(|ended| ended.id));
    }
    // A native session whose application key is the live enrolled key of
    // exactly one of the owner's devices is that device's; the profile's turn
    // orders this with an enrollment of the key.
    let bound;
    let session = match (&ctx.generation, session.device) {
        (Some(generation), None) => {
            let holders = tx.run(
                "MATCH (a:SidDeviceAttestation)
                 WHERE a.profile_id = $profile AND a.key_thumbprint = $jkt
                   AND a.status <> 'revoked'
                 RETURN a.device_id AS device_id",
                Params::default()
                    .with(
                        "profile",
                        Value::Binary(session.profile_id.as_bytes().to_vec()),
                    )
                    .with("jkt", Value::String(generation.key_jkt.clone())),
            )?;
            match holders.as_slice() {
                [only] => {
                    let device =
                        sid_core::models::DeviceId::from_slice(&get_bytes(only, "device_id")?)
                            .map_err(|e| SidError::Storage(format!("stored device id: {e}")))?;
                    bound = Session {
                        device: Some(device),
                        ..session.clone()
                    };
                    &bound
                }
                _ => session,
            }
        }
        _ => session,
    };
    insert(tx, session)?;
    Ok(evicted)
}

fn token(row: &Row) -> SidResult<RefreshToken> {
    Ok(RefreshToken {
        id: get_uuid(row, "id")?,
        token_hash: get_bytes(row, "token_hash")?,
        session_id: get_id(row, "session_id")?,
        profile_id: get_id(row, "profile_id")?,
        client_id: get_text(row, "client_id")?,
        scopes: get_texts(row, "scopes")?,
        resource: get_id(row, "resource_id")?,
        expires_at: get_time(row, "expires_at")?,
        created_at: get_time(row, "created_at")?,
        revoked: get_bool(row, "revoked")?,
        replaced_by: get_opt_uuid(row, "replaced_by")?,
        family_id: get_uuid(row, "family_id")?,
        grace_expires_at: get_opt_time(row, "grace_expires_at")?,
        dpop_jkt: get_opt_text(row, "dpop_jkt")?,
    })
}

/// Store a new refresh token in `tx`; an existing id or hash is `Conflict`.
pub(super) fn insert_token(tx: &Statements<'_>, token: &RefreshToken) -> SidResult<()> {
    if !tx
        .run(
            "MATCH (t:SidRefreshToken) WHERE t.id = $id RETURN t.id AS id",
            Params::default().with("id", uuid(&token.id)),
        )?
        .is_empty()
    {
        return Err(SidError::Conflict("refresh token already exists".into()));
    }
    tx.run(
        "CREATE (t:SidRefreshToken {id: $id, token_hash: $token_hash, session_id: $session_id,
            profile_id: $profile_id, client_id: $client_id, scopes: $scopes,
            resource_id: $resource_id, expires_at: $expires_at, created_at: $created_at,
            revoked: $revoked, replaced_by: $replaced_by, family_id: $family_id,
            grace_expires_at: $grace_expires_at, dpop_jkt: $dpop_jkt})",
        Params::default()
            .with("id", uuid(&token.id))
            .with("token_hash", Value::Binary(token.token_hash.clone()))
            .with("session_id", session_value(token.session_id))
            .with("profile_id", profile_value(token.profile_id))
            .with("client_id", Value::String(token.client_id.clone()))
            .with("scopes", texts(&token.scopes))
            .with("resource_id", uuid(token.resource.as_uuid()))
            .with("expires_at", time(token.expires_at))
            .with("created_at", time(token.created_at))
            .with("revoked", Value::Bool(token.revoked))
            .with("replaced_by", opt_uuid(token.replaced_by.as_ref()))
            .with("family_id", uuid(&token.family_id))
            .with("grace_expires_at", opt_time(token.grace_expires_at))
            .with("dpop_jkt", opt_text(token.dpop_jkt.as_deref())),
    )?;
    Ok(())
}

/// Revoke the tokens `property` names, those in a grace window included:
/// the window ends with them. Returns how many changed.
fn revoke_tokens(tx: &Statements<'_>, property: &str, value: Value) -> SidResult<u64> {
    get_count(&tx.run(
        &format!(
            "MATCH (t:SidRefreshToken) WHERE t.{property} = $value
               AND (t.revoked = false OR t.grace_expires_at IS NOT NULL)
             SET t.revoked = true, t.grace_expires_at = null
             RETURN count(*) AS n"
        ),
        Params::default().with("value", value),
    )?)
}

fn code(row: &Row) -> SidResult<AuthorizationCode> {
    Ok(AuthorizationCode {
        code_hash: get_bytes(row, "code_hash")?,
        profile_id: get_id(row, "profile_id")?,
        client_id: get_text(row, "client_id")?,
        redirect_uri: get_text(row, "redirect_uri")?,
        scopes: get_texts(row, "scopes")?,
        resource: get_id(row, "resource_id")?,
        code_challenge: get_opt_text(row, "code_challenge")?,
        nonce: get_opt_text(row, "nonce")?,
        authentication: GrantAuthentication {
            session: get_id(row, "authorizing_session_id")?,
            authenticated_at: get_time(row, "authenticated_at")?,
            amr: get_texts(row, "amr")?,
            assurance_level: level(row, "assurance_level")?,
            elevation: elevation(row)?,
            external_sign_in: external_sign_in(row)?,
        },
        expires_at: get_time(row, "expires_at")?,
        created_at: get_time(row, "created_at")?,
        used: get_bool(row, "used")?,
        session_id: get_opt_id(row, "session_id")?,
        presentation: get_opt_bytes(row, "presentation")?,
        own_use: own_use(row)?,
        invitation: get_opt_id(row, "invitation")?,
        issuer_site: get_opt_bytes(row, "issuer_site_certificate")?
            .map(|certificate| {
                let chain = get_opt_bytes(row, "issuer_site_chain")?.unwrap_or_default();
                sid_core::models::SiteEnrollment::from_stored(certificate, &chain)
                    .ok_or_else(|| SidError::Storage("issuer_site: malformed".into()))
            })
            .transpose()?,
        invitation_confirmation: get_opt_bytes(row, "invitation_confirmation")?
            .map(|stored| sid_core::models::InvitationConfirmation::from_stored(&stored))
            .transpose()?,
    })
}

fn presented(row: &Row) -> SidResult<NativePresented> {
    let state = match get_opt_bytes(row, "exchange")? {
        None => NativeGenerationState::Current,
        Some(exchange) => NativeGenerationState::Rotated {
            exchange: NativeExchange::from_bytes(&exchange)
                .ok_or_else(|| SidError::Storage("exchange: not 16 bytes".into()))?,
            successor: get_uuid(row, "successor_id")?,
            redeliver_until: get_time(row, "redeliver_until")?,
            sealed: get_opt_bytes(row, "sealed")?,
        },
    };
    Ok(NativePresented {
        generation: get_uuid(row, "id")?,
        session_id: get_id(row, "session_id")?,
        key_jkt: get_text(row, "key_jkt")?,
        expires_at: get_time(row, "expires_at")?,
        state,
    })
}

/// Store `generation` and its credentials in `tx`.
pub(super) fn insert_generation(
    tx: &Statements<'_>,
    generation: &NativeGeneration,
) -> SidResult<()> {
    tx.run(
        "CREATE (g:SidNativeGeneration {id: $id, session_id: $session_id, key_jkt: $key_jkt,
            expires_at: $expires_at, created_at: $created_at})",
        Params::default()
            .with("id", uuid(&generation.id))
            .with("session_id", session_value(generation.session_id))
            .with("key_jkt", Value::String(generation.key_jkt.clone()))
            .with("expires_at", time(generation.expires_at))
            .with("created_at", time(generation.created_at)),
    )?;
    for hash in &generation.credential_hashes {
        tx.run(
            "CREATE (c:SidNativeCredential {credential_hash: $hash, generation_id: $generation})",
            Params::default()
                .with("hash", Value::Binary(hash.clone()))
                .with("generation", uuid(&generation.id)),
        )?;
    }
    Ok(())
}

/// Whether session `id` exists unexpired, claimed for a record created under
/// it: ending it, which removes what it reads of the session's, conflicts
/// with this transaction either way round.
fn claim_live_session(tx: &Statements<'_>, id: SessionId) -> SidResult<bool> {
    let rows = tx.run(
        "MATCH (s:SidSession) WHERE s.id = $id AND s.expires_at > $now RETURN id(s) AS node",
        Params::default()
            .with("id", session_value(id))
            .with("now", time(Timestamp::now())),
    )?;
    claim_first(tx, &rows)
}

/// Whether session `id` exists, claimed as [`claim_live_session`] claims it.
pub(super) fn claim_session(tx: &Statements<'_>, id: SessionId) -> SidResult<bool> {
    let rows = tx.run(
        "MATCH (s:SidSession) WHERE s.id = $id RETURN id(s) AS node",
        Params::default().with("id", session_value(id)),
    )?;
    claim_first(tx, &rows)
}

/// Fail with `Fenced` unless `profile` can still sign in and `session` is
/// still its live sign-in, fresh until `fresh_until` when given. Both nodes
/// are held for the commit: a sign-out or a status change committed
/// meanwhile conflicts with this transaction.
pub(super) fn check_fence(
    tx: &Statements<'_>,
    session: SessionId,
    profile: ProfileId,
    fresh_until: Option<Timestamp>,
) -> SidResult<()> {
    let fenced = |what: &str| SidError::Fenced(format!("the sign-in {what}"));
    let owner = tx.run(
        "MATCH (p:SidProfile) WHERE p.id = $id RETURN id(p) AS node, p.status AS status",
        Params::default().with("id", profile_value(profile)),
    )?;
    let can_sign_in = match owner.first() {
        Some(row) => {
            get_parsed::<sid_core::models::ProfileStatus>(row, "status")?.can_authenticate()
        }
        None => false,
    };
    if !super::hold_first(tx, &owner)? || !can_sign_in {
        return Err(fenced("belongs to an account that can no longer sign in"));
    }
    let now = Timestamp::now();
    let live = tx.run(
        "MATCH (s:SidSession) WHERE s.id = $id AND s.profile_id = $profile
             AND s.expires_at > $now
         RETURN id(s) AS node",
        Params::default()
            .with("id", session_value(session))
            .with("profile", profile_value(profile))
            .with("now", time(now)),
    )?;
    if !super::hold_first(tx, &live)? {
        return Err(fenced("ended"));
    }
    if fresh_until.is_some_and(|until| now >= until) {
        return Err(fenced("is no longer fresh"));
    }
    Ok(())
}

impl CoordinodeBackend {
    pub(super) async fn create_session(
        &self,
        session: &Session,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let stored = session.clone();
        self.mutate(format!("session:{}", session.id), ctx, move |tx| {
            super::profile::claim_profile(tx, stored.profile_id)?;
            insert(tx, &stored)
        })
        .await
    }

    pub(super) async fn record_session_authentication(
        &self,
        id: SessionId,
        expected: &SessionAuthentication,
        new: &SessionAuthentication,
        browser: Option<&sid_core::models::BrowserRotation>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let (expected, new, browser) = (expected.clone(), new.clone(), browser.copied());
        self.transaction(move |tx| {
            let Some(stored) = get(tx, id)? else {
                return Ok(Decision::Abandon(false));
            };
            let current = SessionAuthentication {
                assurance_level: stored.assurance_level,
                elevation: stored.elevation,
                authenticated_at: stored.authenticated_at,
                amr: stored.amr.clone(),
            };
            if stored.expires_at <= Timestamp::now()
                || current != expected
                || browser.is_some_and(|b| stored.browser_secret_hash != Some(b.replaced))
            {
                return Ok(Decision::Abandon(false));
            }
            if let Some(rotation) = browser {
                tx.run(
                    "MATCH (s:SidSession) WHERE s.id = $id
                     SET s.browser_secret_hash = $hash, s.browser_csrf = $csrf",
                    Params::default()
                        .with("id", session_value(id))
                        .with(
                            "hash",
                            Value::Binary(rotation.secret_hash.as_bytes().to_vec()),
                        )
                        .with("csrf", Value::Binary(rotation.csrf.as_bytes().to_vec())),
                )?;
            }
            tx.run(
                "MATCH (s:SidSession) WHERE s.id = $id
                 SET s.assurance_level = $assurance_level, s.elevation_level = $elevation_level,
                     s.elevation_until = $elevation_until, s.authenticated_at = $authenticated_at,
                     s.amr = $amr",
                elevation_params(
                    Params::default()
                        .with("id", session_value(id))
                        .with(
                            "assurance_level",
                            Value::String(new.assurance_level.as_str().into()),
                        )
                        .with("authenticated_at", time(new.authenticated_at))
                        .with("amr", texts(&new.amr)),
                    new.elevation,
                ),
            )?;
            finalize(tx, &format!("session:{id}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn create_session_atomic(
        &self,
        session: &Session,
        max_sessions: u32,
        proved_by: Option<SignInProof<'_>>,
        pending: Option<(SessionId, &SessionEnd, Option<&Credential>)>,
        ctx: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        let session = session.clone();
        let proof = proved_by.map(OwnedProof::from);
        let pending = pending.map(|(id, end, binds)| (id, end.clone(), binds.cloned()));
        self.transaction(move |tx| {
            let mut ctx = ctx.clone();
            let evicted = create_limited(
                tx,
                &session,
                max_sessions,
                proof.as_ref().map(OwnedProof::borrow),
                pending
                    .as_ref()
                    .map(|(id, end, binds)| (*id, end, binds.as_ref())),
                &mut ctx,
            )?;
            finalize(tx, &format!("profile:{}", session.profile_id), ctx)?;
            Ok(Decision::Commit(evicted))
        })
        .await
    }

    pub(super) async fn get_session(&self, id: SessionId) -> SidResult<Option<Session>> {
        self.transaction(move |tx| get(tx, id).map(Decision::Abandon))
            .await
    }

    pub(super) async fn get_session_by_browser_secret(
        &self,
        hash: &BrowserSecretHash,
    ) -> SidResult<Option<Session>> {
        let hash = hash.as_bytes().to_vec();
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (s:SidSession) WHERE s.browser_secret_hash = $hash RETURN {SESSION}"
                ),
                Params::default().with("hash", Value::Binary(hash.clone())),
            )?;
            Ok(Decision::Abandon(rows.first().map(session).transpose()?))
        })
        .await
    }

    pub(super) async fn list_sessions(&self, owner: ProfileId) -> SidResult<Vec<Session>> {
        self.transaction(move |tx| profile_sessions(tx, owner).map(Decision::Abandon))
            .await
    }

    /// See `GrantStore::report_application_session`. The session's node is
    /// claimed, so its end and concurrent first reports conflict with this
    /// transaction; a stored report is written in place, so concurrent
    /// updates of it conflict too.
    pub(super) async fn report_application_session(
        &self,
        report: &ApplicationSessionReport,
        ctx: MutationContext,
    ) -> SidResult<ReportOutcome> {
        let report = report.clone();
        self.transaction(move |tx| {
            let issued = get(tx, report.session_id)?;
            if issued.is_some() && !claim_session(tx, report.session_id)? {
                return Err(SidError::Conflict("the reported session changed".into()));
            }
            let key = || {
                Params::default()
                    .with("session", session_value(report.session_id))
                    .with("client", Value::String(report.client_id.clone()))
                    .with("local", Value::String(report.application_session.clone()))
            };
            let rows = tx.run(
                &format!(
                    "MATCH (r:SidReportedSession) WHERE r.session_id = $session
                     AND r.client_id = $client AND r.application_session = $local
                     RETURN {REPORTED}"
                ),
                key(),
            )?;
            let stored = rows
                .first()
                .map(reported)
                .transpose()?
                .map(|r| StoredReport {
                    state: r.state,
                    observed_at: r.observed_at,
                });
            let state = match &issued {
                Some(s) if s.expires_at > report.received_at => IssuedSessionState::Live {
                    client_id: s.client_id.as_deref(),
                },
                Some(s) => IssuedSessionState::Expired {
                    client_id: s.client_id.as_deref(),
                },
                None => IssuedSessionState::Gone,
            };
            let observation = |params: Params| {
                params
                    .with("state", Value::Int(reported_state_code(report.state)))
                    .with("observed", time(report.observed_at))
                    .with("received", time(report.received_at))
            };
            match report.decide(state, stored) {
                ReportWrite::Nothing(outcome) => return Ok(Decision::Abandon(outcome)),
                ReportWrite::Insert => {
                    let Some(issued) = &issued else {
                        return Err(SidError::Internal(
                            "a report stored without its session".into(),
                        ));
                    };
                    // Reports of this owner past their retention go first.
                    tx.run(
                        "MATCH (r:SidReportedSession) WHERE r.profile_id = $owner
                         AND r.session_expires_at < $kept DETACH DELETE r",
                        Params::default()
                            .with("owner", profile_value(issued.profile_id))
                            .with("kept", time(report.received_at - REPORT_KEPT_AFTER_EXPIRY)),
                    )?;
                    tx.run(
                        "CREATE (r:SidReportedSession {session_id: $session, client_id: $client,
                         application_session: $local, profile_id: $owner, state: $state,
                         observed_at: $observed, received_at: $received,
                         session_expires_at: $expires})",
                        observation(key())
                            .with("owner", profile_value(issued.profile_id))
                            .with("expires", time(issued.expires_at)),
                    )?;
                }
                ReportWrite::Update => {
                    tx.run(
                        "MATCH (r:SidReportedSession) WHERE r.session_id = $session
                         AND r.client_id = $client AND r.application_session = $local
                         SET r.state = $state, r.observed_at = $observed,
                         r.received_at = $received",
                        observation(key()),
                    )?;
                }
            }
            finalize(tx, &format!("session:{}", report.session_id), ctx.clone())?;
            Ok(Decision::Commit(ReportOutcome::Recorded))
        })
        .await
    }

    /// See `GrantStore::import_application_session`. Concurrent imports of
    /// one report create one node: the second sees the first's on its rerun.
    pub(super) async fn import_application_session(
        &self,
        report: &ReportedApplicationSession<ProfileId>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let report = report.clone();
        self.transaction(move |tx| {
            let key = || {
                Params::default()
                    .with("session", session_value(report.session_id))
                    .with("client", Value::String(report.client_id.clone()))
                    .with("local", Value::String(report.application_session.clone()))
            };
            let rows = tx.run(
                &format!(
                    "MATCH (r:SidReportedSession) WHERE r.session_id = $session
                     AND r.client_id = $client AND r.application_session = $local
                     RETURN {REPORTED}"
                ),
                key(),
            )?;
            if let Some(row) = rows.first() {
                if reported(row)? != report {
                    return Err(SidError::Conflict(
                        "a different report is stored for this local session".into(),
                    ));
                }
                return Ok(Decision::Abandon(false));
            }
            // The owner's node is claimed: concurrent imports of one report
            // conflict here, and the rerun finds the node the first created.
            let owner = tx.run(
                "MATCH (p:SidProfile) WHERE p.id = $id RETURN id(p) AS node",
                Params::default().with("id", profile_value(report.owner)),
            )?;
            if !claim_first(tx, &owner)? {
                return Err(SidError::NotFound(format!("profile {}", report.owner)));
            }
            tx.run(
                "CREATE (r:SidReportedSession {session_id: $session, client_id: $client,
                 application_session: $local, profile_id: $owner, state: $state,
                 observed_at: $observed, received_at: $received,
                 session_expires_at: $expires})",
                key()
                    .with("owner", profile_value(report.owner))
                    .with("state", Value::Int(reported_state_code(report.state)))
                    .with("observed", time(report.observed_at))
                    .with("received", time(report.received_at))
                    .with("expires", time(report.session_expires_at)),
            )?;
            finalize(tx, &format!("session:{}", report.session_id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn list_application_sessions(
        &self,
        owner: ProfileId,
    ) -> SidResult<Vec<ReportedApplicationSession<ProfileId>>> {
        let kept = Timestamp::now() - REPORT_KEPT_AFTER_EXPIRY;
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (r:SidReportedSession) WHERE r.profile_id = $owner
                     AND r.session_expires_at >= $kept RETURN {REPORTED}"
                ),
                Params::default()
                    .with("owner", profile_value(owner))
                    .with("kept", time(kept)),
            )?;
            let mut reports = rows.iter().map(reported).collect::<SidResult<Vec<_>>>()?;
            reports.sort_by_key(|r| std::cmp::Reverse(r.received_at));
            Ok(Decision::Abandon(reports))
        })
        .await
    }

    pub(super) async fn touch_session(&self, id: SessionId, at: Timestamp) -> SidResult<()> {
        self.transaction(move |tx| {
            let Some(stored) = get(tx, id)? else {
                return Ok(Decision::Abandon(()));
            };
            // Last activity only moves forward.
            if stored.last_activity_at.is_some_and(|last| last >= at) {
                return Ok(Decision::Abandon(()));
            }
            tx.run(
                "MATCH (s:SidSession) WHERE s.id = $id SET s.last_activity_at = $at",
                Params::default()
                    .with("id", session_value(id))
                    .with("at", time(at)),
            )?;
            Ok(Decision::Commit(()))
        })
        .await
    }

    pub(super) async fn delete_session(
        &self,
        id: SessionId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> SidResult<Vec<SessionId>> {
        let end = end.clone();
        self.transaction(move |tx| {
            let mut ctx = ctx.clone();
            let ended = end_with_dependents(tx, id)?;
            owe_ends(tx, &end, &ended, &mut ctx.work)?;
            finalize(tx, &format!("session:{id}"), ctx)?;
            Ok(Decision::Commit(ended.into_iter().map(|s| s.id).collect()))
        })
        .await
    }

    pub(super) async fn delete_sessions_by_profile(
        &self,
        profile: ProfileId,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let end = end.clone();
        self.transaction(move |tx| {
            let mut ctx = ctx.clone();
            let sessions = end_profile_sessions(tx, profile, &end, &mut ctx)?;
            ctx.record_effect(&sessions.len())?;
            finalize(tx, &format!("profile:{profile}"), ctx)?;
            Ok(Decision::Commit(sessions))
        })
        .await
    }

    pub(super) async fn list_active_sessions(
        &self,
        filter: &sid_core::models::SessionFilter,
        now: jiff::Timestamp,
    ) -> SidResult<Vec<Session>> {
        let filter = filter.clone();
        self.read(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (s:SidSession) WHERE s.expires_at > $now
                       AND ($client IS NULL OR s.client_id = $client)
                     RETURN {SESSION}"
                ),
                Params::default().with("now", super::time(now)).with(
                    "client",
                    filter.client_id.clone().map_or(Value::Null, Value::String),
                ),
            )?;
            let mut sessions = rows
                .iter()
                .map(session)
                .collect::<SidResult<Vec<_>>>()?
                .into_iter()
                .filter(|s| {
                    filter
                        .profiles
                        .as_ref()
                        .is_none_or(|p| p.contains(&s.profile_id))
                        && filter.ip.is_none_or(|ip| s.ip_address == Some(ip))
                        && filter.started_after.is_none_or(|t| s.created_at >= t)
                        && filter.started_before.is_none_or(|t| s.created_at < t)
                })
                .collect::<Vec<_>>();
            sessions.sort_by_key(|s| std::cmp::Reverse((s.created_at, s.id)));
            Ok(sessions)
        })
        .await
    }

    pub(super) async fn session_activity(
        &self,
        since: Timestamp,
        now: Timestamp,
    ) -> SidResult<Vec<(Timestamp, Timestamp)>> {
        self.read(move |tx| {
            let mut intervals = Vec::new();
            let params = || {
                Params::default()
                    .with("since", time(since))
                    .with("now", time(now))
            };
            for row in &tx.run(
                "MATCH (s:SidSession) WHERE s.expires_at > $since AND s.created_at <= $now
                 RETURN s.created_at AS started_at, s.expires_at AS ended_at",
                params(),
            )? {
                let ended: Timestamp = get_time(row, "ended_at")?;
                intervals.push((get_time(row, "started_at")?, ended.min(now)));
            }
            for row in &tx.run(
                "MATCH (i:SidSessionInterval) WHERE i.ended_at > $since AND i.started_at <= $now
                 RETURN i.started_at AS started_at, i.ended_at AS ended_at",
                params(),
            )? {
                intervals.push((get_time(row, "started_at")?, get_time(row, "ended_at")?));
            }
            Ok(intervals)
        })
        .await
    }

    pub(super) async fn export_session_intervals(
        &self,
    ) -> SidResult<Vec<sid_core::models::SessionInterval>> {
        self.read(|tx| {
            let mut intervals = tx
                .run(
                    "MATCH (i:SidSessionInterval)
                     RETURN i.started_at AS started_at, i.ended_at AS ended_at",
                    Params::default(),
                )?
                .iter()
                .map(|row| {
                    Ok(sid_core::models::SessionInterval {
                        started_at: get_time(row, "started_at")?,
                        ended_at: get_time(row, "ended_at")?,
                    })
                })
                .collect::<SidResult<Vec<_>>>()?;
            intervals.sort_by_key(|i| (i.ended_at, i.started_at));
            Ok(intervals)
        })
        .await
    }

    pub(super) async fn import_session_intervals(
        &self,
        intervals: &[sid_core::models::SessionInterval],
        ctx: MutationContext,
    ) -> SidResult<()> {
        let intervals = intervals.to_vec();
        self.transaction(move |tx| {
            tx.run(
                "MATCH (i:SidSessionInterval) DETACH DELETE i",
                Params::default(),
            )?;
            for interval in &intervals {
                tx.run(
                    "CREATE (:SidSessionInterval {started_at: $started, ended_at: $ended})",
                    Params::default()
                        .with("started", time(interval.started_at))
                        .with("ended", time(interval.ended_at)),
                )?;
            }
            finalize(tx, "sessions:intervals", ctx.clone())?;
            Ok(Decision::Commit(()))
        })
        .await
    }

    pub(super) async fn prune_session_intervals(
        &self,
        before: Timestamp,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        self.transaction(move |tx| {
            let pruned = get_count(&tx.run(
                "MATCH (i:SidSessionInterval) WHERE i.ended_at < $before DETACH DELETE i
                 RETURN count(*) AS n",
                Params::default().with("before", time(before)),
            )?)?;
            finalize(tx, "sessions:intervals", ctx.clone())?;
            Ok(Decision::Commit(pruned))
        })
        .await
    }

    pub(super) async fn delete_sessions_by_client(
        &self,
        client: Option<String>,
        end: &SessionEnd,
        ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let end = end.clone();
        let chain = client.as_deref().map_or_else(
            || "sessions:all".to_owned(),
            |c| format!("client:{c}:sessions"),
        );
        self.transaction(move |tx| {
            let mut ctx = ctx.clone();
            let sessions = end_client_sessions(tx, client.as_deref(), &end, &mut ctx)?;
            ctx.record_effect(&sessions.len())?;
            finalize(tx, &chain, ctx)?;
            Ok(Decision::Commit(sessions))
        })
        .await
    }

    pub(super) async fn revoke_profile(
        &self,
        profile: &sid_core::models::Profile,
        end: &SessionEnd,
        revoked_by: &str,
        ctx: MutationContext,
    ) -> SidResult<Option<sid_core::models::ProfileRevocation>> {
        let (stored, end, revoked_by) = (profile.clone(), end.clone(), revoked_by.to_owned());
        self.transaction(move |tx| {
            let mut ctx = ctx.clone();
            if !super::profile::update(tx, &stored)? {
                return Ok(Decision::Abandon(None));
            }
            let sessions = end_profile_sessions(tx, stored.id, &end, &mut ctx)?;
            let pats = super::directory::revoke_active(tx, stored.id, &revoked_by)?;
            let credentials = super::credential::revoke_credentials_in(tx, stored.id)?;
            super::reset::end_open_resets(tx, stored.id)?;
            super::lifecycle::end_unused_links(tx, stored.id)?;
            super::principal::advance_assignments(tx, stored.id)?;
            let consents = super::consent::revoke_consents_in(tx, stored.id)?;
            let revocation = sid_core::models::ProfileRevocation {
                sessions,
                pats,
                credentials,
                consents,
            };
            revocation.record(stored.id, &end, &mut ctx)?;
            finalize(tx, &format!("profile:{}:revocation", stored.id), ctx)?;
            Ok(Decision::Commit(Some(revocation)))
        })
        .await
    }

    // === Refresh tokens ===

    pub(super) async fn create_refresh_token(
        &self,
        token: &RefreshToken,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let stored = token.clone();
        self.mutate(format!("refresh_token:{}", token.id), ctx, move |tx| {
            // Ending the session removes its tokens: the claim makes that
            // conflict with this creation.
            if !claim_session(tx, stored.session_id)? {
                return Err(SidError::NotFound(format!("session {}", stored.session_id)));
            }
            insert_token(tx, &stored)
        })
        .await
    }

    pub(super) async fn get_refresh_token_by_hash(
        &self,
        hash: &[u8],
    ) -> SidResult<Option<RefreshToken>> {
        let hash = hash.to_vec();
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!("MATCH (t:SidRefreshToken) WHERE t.token_hash = $hash RETURN {TOKEN}"),
                Params::default().with("hash", Value::Binary(hash.clone())),
            )?;
            Ok(Decision::Abandon(rows.first().map(token).transpose()?))
        })
        .await
    }

    pub(super) async fn revoke_refresh_tokens_by_session(
        &self,
        id: SessionId,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        self.transaction(move |tx| {
            let revoked = revoke_tokens(tx, "session_id", session_value(id))?;
            finalize(tx, &format!("session:{id}"), ctx.clone())?;
            Ok(Decision::Commit(revoked))
        })
        .await
    }

    pub(super) async fn revoke_refresh_tokens_by_family(
        &self,
        family: Uuid,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        self.transaction(move |tx| {
            let revoked = revoke_tokens(tx, "family_id", uuid(&family))?;
            finalize(tx, &format!("token_family:{family}"), ctx.clone())?;
            Ok(Decision::Commit(revoked))
        })
        .await
    }

    pub(super) async fn rotate_refresh_token(
        &self,
        old: Uuid,
        new: &RefreshToken,
        grace_expires_at: Timestamp,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let new = new.clone();
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!("MATCH (t:SidRefreshToken) WHERE t.id = $id RETURN {TOKEN}"),
                Params::default().with("id", uuid(&old)),
            )?;
            let Some(stored) = rows.first().map(token).transpose()? else {
                return Ok(Decision::Abandon(false));
            };
            let now = Timestamp::now();
            let usable = stored.expires_at > now
                && (!stored.revoked || stored.grace_expires_at.is_some_and(|g| g > now));
            if !usable {
                return Ok(Decision::Abandon(false));
            }
            // An existing grace window is kept.
            let grace = stored.grace_expires_at.unwrap_or(grace_expires_at);
            tx.run(
                "MATCH (t:SidRefreshToken) WHERE t.id = $id
                 SET t.revoked = true, t.replaced_by = $new, t.grace_expires_at = $grace",
                Params::default()
                    .with("id", uuid(&old))
                    .with("new", uuid(&new.id))
                    .with("grace", time(grace)),
            )?;
            insert_token(tx, &new)?;
            finalize(tx, &format!("token_family:{}", new.family_id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    // === Authorization codes ===

    pub(super) async fn create_auth_code(
        &self,
        code: &AuthorizationCode,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let code = code.clone();
        // On its authorizing session's chain: codes of other sessions write
        // no shared head, so they do not conflict.
        let chain = format!("session:{}", code.authentication.session);
        self.mutate(chain, ctx, move |tx| store_code(tx, &code))
            .await
    }

    pub(super) async fn get_auth_code_by_hash(
        &self,
        hash: &[u8],
    ) -> SidResult<Option<AuthorizationCode>> {
        let hash = hash.to_vec();
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!("MATCH (a:SidAuthCode) WHERE a.code_hash = $hash RETURN {CODE}"),
                Params::default().with("hash", Value::Binary(hash.clone())),
            )?;
            Ok(Decision::Abandon(rows.first().map(code).transpose()?))
        })
        .await
    }

    pub(super) async fn redeem_auth_code(
        &self,
        hash: &[u8],
        session: &Session,
        refresh_token: &RefreshToken,
        ctx: MutationContext,
    ) -> SidResult<AuthCodeRedemption> {
        let (hash, session, refresh_token) =
            (hash.to_vec(), session.clone(), refresh_token.clone());
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!("MATCH (a:SidAuthCode) WHERE a.code_hash = $hash RETURN {CODE}"),
                Params::default().with("hash", Value::Binary(hash.clone())),
            )?;
            let stored = rows.first().map(code).transpose()?;
            match stored {
                Some(stored) if !stored.used => {}
                other => {
                    return Ok(Decision::Abandon(AuthCodeRedemption::AlreadyRedeemed {
                        session_id: other.and_then(|c| c.session_id),
                    }));
                }
            }
            // Concurrent redemptions all write the code: one commits.
            tx.run(
                "MATCH (a:SidAuthCode) WHERE a.code_hash = $hash
                 SET a.used = true, a.session_id = $session",
                Params::default()
                    .with("hash", Value::Binary(hash.clone()))
                    .with("session", session_value(session.id)),
            )?;
            insert(tx, &session)?;
            insert_token(tx, &refresh_token)?;
            if let Some(invite) = session.invitation {
                super::accepted_invitation::accept(tx, session.profile_id, invite)?;
            }
            finalize(tx, &format!("session:{}", session.id), ctx.clone())?;
            Ok(Decision::Commit(AuthCodeRedemption::Redeemed))
        })
        .await
    }

    // === Native generations ===

    pub(super) async fn native_generation_by_credential(
        &self,
        hash: &[u8],
    ) -> SidResult<Option<NativePresented>> {
        let hash = hash.to_vec();
        self.transaction(move |tx| {
            let credential = tx.run(
                "MATCH (c:SidNativeCredential) WHERE c.credential_hash = $hash
                 RETURN c.generation_id AS generation",
                Params::default().with("hash", Value::Binary(hash.clone())),
            )?;
            let Some(row) = credential.first() else {
                return Ok(Decision::Abandon(None));
            };
            let rows = tx.run(
                &format!("MATCH (g:SidNativeGeneration) WHERE g.id = $id RETURN {GENERATION}"),
                Params::default().with("id", Value::Binary(get_bytes(row, "generation")?)),
            )?;
            Ok(Decision::Abandon(rows.first().map(presented).transpose()?))
        })
        .await
    }

    pub(super) async fn rotate_native_generation(
        &self,
        rotation: NativeRotation<'_>,
        ctx: MutationContext,
    ) -> SidResult<NativeRotationOutcome> {
        let (presented_id, exchange, successor, sealed, redeliver_until) = (
            rotation.presented,
            rotation.exchange,
            rotation.successor.clone(),
            rotation.sealed.to_vec(),
            rotation.redeliver_until,
        );
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!("MATCH (g:SidNativeGeneration) WHERE g.id = $id RETURN {GENERATION}"),
                Params::default().with("id", uuid(&presented_id)),
            )?;
            // The generation went with its session.
            let Some(current) = rows.first().map(presented).transpose()? else {
                return Ok(Decision::Abandon(NativeRotationOutcome::Ended));
            };
            if !claim_live_session(tx, current.session_id)? {
                return Ok(Decision::Abandon(NativeRotationOutcome::Ended));
            }
            match current.state.rotation_by(exchange, Timestamp::now()) {
                NativeRotationDecision::Answer(outcome) => Ok(Decision::Abandon(outcome)),
                NativeRotationDecision::CommitSuccessor => {
                    // Its predecessor's redelivery ends now that this one is used.
                    tx.run(
                        "MATCH (g:SidNativeGeneration) WHERE g.successor_id = $id SET g.sealed = null",
                        Params::default().with("id", uuid(&presented_id)),
                    )?;
                    // Concurrent rotations of one generation all write it.
                    tx.run(
                        "MATCH (g:SidNativeGeneration) WHERE g.id = $id
                         SET g.exchange = $exchange, g.successor_id = $successor,
                             g.redeliver_until = $until, g.sealed = $sealed",
                        Params::default()
                            .with("id", uuid(&presented_id))
                            .with("exchange", Value::Binary(exchange.as_bytes().to_vec()))
                            .with("successor", uuid(&successor.id))
                            .with("until", time(redeliver_until))
                            .with("sealed", Value::Binary(sealed.clone())),
                    )?;
                    insert_generation(tx, &successor)?;
                    finalize(tx, &format!("session:{}", current.session_id), ctx.clone())?;
                    Ok(Decision::Commit(NativeRotationOutcome::Rotated))
                }
            }
        })
        .await
    }

    // === Moving a session's grants ===

    pub(super) async fn export_session_grants(&self, id: SessionId) -> SidResult<SessionGrants> {
        self.transaction(move |tx| Ok(Decision::Abandon(session_grants(tx, id)?)))
            .await
    }

    pub(super) async fn import_session_grants(
        &self,
        grants: &SessionGrants,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        if grants
            .refresh_tokens
            .iter()
            .any(|t| t.session_id != grants.session)
            || grants
                .authorization_codes
                .iter()
                .any(|c| c.authentication.session != grants.session)
            || grants
                .native_generations
                .iter()
                .any(|g| g.generation.session_id != grants.session)
        {
            return Err(SidError::Validation(
                "a grant names another session than the one it moves with".into(),
            ));
        }
        let mut given = grants.clone();
        for generation in &mut given.native_generations {
            generation.generation.credential_hashes.sort();
        }
        self.transaction(move |tx| {
            // Ending the session removes its grants: the claim makes that
            // conflict with this import.
            if !claim_session(tx, given.session)? {
                return Err(SidError::NotFound(format!("session {}", given.session)));
            }
            let stored = session_grants(tx, given.session)?;
            let mut written = false;
            for token in &given.refresh_tokens {
                if !same(
                    stored.refresh_tokens.iter().find(|t| t.id == token.id),
                    token,
                    "refresh token",
                )? {
                    insert_token(tx, token)?;
                    written = true;
                }
            }
            for code in &given.authorization_codes {
                let held = stored
                    .authorization_codes
                    .iter()
                    .find(|c| c.code_hash == code.code_hash);
                if !same(held, code, "authorization code")? {
                    insert_code(tx, code)?;
                    written = true;
                }
            }
            for generation in &given.native_generations {
                let held = stored
                    .native_generations
                    .iter()
                    .find(|g| g.generation.id == generation.generation.id);
                if !same(held, generation, "native generation")? {
                    insert_stored_generation(tx, generation)?;
                    written = true;
                }
            }
            if !written {
                return Ok(Decision::Abandon(false));
            }
            finalize(tx, &format!("session:{}", given.session), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }
}

/// `stored` is `given`, or nothing is stored under its key.
fn same<T: PartialEq>(stored: Option<&T>, given: &T, what: &str) -> SidResult<bool> {
    match stored {
        None => Ok(false),
        Some(stored) if stored == given => Ok(true),
        Some(_) => Err(SidError::Conflict(format!(
            "a different {what} is stored under the same key"
        ))),
    }
}

/// Every grant session `id` holds, as stored, read in `tx`.
fn session_grants(tx: &Statements<'_>, id: SessionId) -> SidResult<SessionGrants> {
    let params = || Params::default().with("id", session_value(id));
    let mut refresh_tokens = tx
        .run(
            &format!("MATCH (t:SidRefreshToken) WHERE t.session_id = $id RETURN {TOKEN}"),
            params(),
        )?
        .iter()
        .map(token)
        .collect::<SidResult<Vec<_>>>()?;
    refresh_tokens.sort_by_key(|t| t.id);
    let mut authorization_codes = tx
        .run(
            &format!("MATCH (a:SidAuthCode) WHERE a.authorizing_session_id = $id RETURN {CODE}"),
            params(),
        )?
        .iter()
        .map(code)
        .collect::<SidResult<Vec<_>>>()?;
    authorization_codes.sort_by(|a, b| a.code_hash.cmp(&b.code_hash));
    let mut native_generations = Vec::new();
    for row in tx.run(
        &format!("MATCH (g:SidNativeGeneration) WHERE g.session_id = $id RETURN {GENERATION}"),
        params(),
    )? {
        let presented = presented(&row)?;
        let mut credential_hashes = tx
            .run(
                "MATCH (c:SidNativeCredential) WHERE c.generation_id = $id
                 RETURN c.credential_hash AS hash",
                Params::default().with("id", uuid(&presented.generation)),
            )?
            .iter()
            .map(|r| get_bytes(r, "hash"))
            .collect::<SidResult<Vec<_>>>()?;
        credential_hashes.sort();
        native_generations.push(StoredNativeGeneration {
            generation: NativeGeneration {
                id: presented.generation,
                session_id: presented.session_id,
                key_jkt: presented.key_jkt,
                credential_hashes,
                expires_at: presented.expires_at,
                created_at: get_time(&row, "created_at")?,
            },
            state: presented.state,
        });
    }
    native_generations.sort_by_key(|g| g.generation.id);
    Ok(SessionGrants {
        session: id,
        refresh_tokens,
        authorization_codes,
        native_generations,
    })
}

/// Store a newly issued `code` in `tx`, under the session that authorized
/// it; an existing code hash is a `Conflict`, an ended session `NotFound`.
pub(super) fn store_code(tx: &Statements<'_>, code: &AuthorizationCode) -> SidResult<()> {
    if !tx
        .run(
            "MATCH (a:SidAuthCode) WHERE a.code_hash = $hash RETURN a.code_hash AS h",
            Params::default().with("hash", Value::Binary(code.code_hash.clone())),
        )?
        .is_empty()
    {
        return Err(SidError::Conflict(
            "authorization code already exists".into(),
        ));
    }
    let auth = &code.authentication;
    check_levels(auth.assurance_level, auth.elevation)?;
    // A logout racing the authorization either ends the session first, and
    // no code is stored, or conflicts with this commit and finds the code to
    // end with it.
    if !claim_session(tx, auth.session)? {
        return Err(SidError::NotFound(format!("session {}", auth.session)));
    }
    insert_code(tx, code)
}

/// Store `code` in `tx` as given, its redemption included.
fn insert_code(tx: &Statements<'_>, code: &AuthorizationCode) -> SidResult<()> {
    if let Some(site) = &code.issuer_site {
        site.check()?;
    }
    tx.run(
        "CREATE (a:SidAuthCode {code_hash: $hash, profile_id: $profile_id,
            client_id: $client_id, redirect_uri: $redirect_uri, scopes: $scopes,
            code_challenge: $code_challenge, nonce: $nonce, expires_at: $expires_at,
            created_at: $created_at, used: $used, session_id: $session_id,
            resource_id: $resource_id, authorizing_session_id: $authorizing,
            authenticated_at: $authenticated_at, amr: $amr,
            assurance_level: $assurance_level, elevation_level: $elevation_level,
            elevation_until: $elevation_until, presentation: $presentation,
            issuer_site_certificate: $issuer_site_certificate,
            issuer_site_chain: $issuer_site_chain, external_sign_in: $external_sign_in,
            own_use: $own_use, invitation_confirmation: $invitation_confirmation,
            invitation: $invitation})",
        grant_authentication_params(
            Params::default()
                .with("own_use", own_use_value(code.own_use))
                .with(
                    "invitation",
                    opt_uuid(code.invitation.as_ref().map(|i| i.as_uuid())),
                )
                .with(
                    "invitation_confirmation",
                    code.invitation_confirmation
                        .as_ref()
                        .map(|c| c.stored())
                        .transpose()?
                        .map_or(Value::Null, Value::Binary),
                )
                .with(
                    "presentation",
                    code.presentation.clone().map_or(Value::Null, Value::Binary),
                )
                .with(
                    "issuer_site_certificate",
                    code.issuer_site
                        .as_ref()
                        .map_or(Value::Null, |s| Value::Binary(s.certificate.clone())),
                )
                .with(
                    "issuer_site_chain",
                    code.issuer_site
                        .as_ref()
                        .map_or(Value::Null, |s| Value::Binary(s.chain_bytes())),
                )
                .with("hash", Value::Binary(code.code_hash.clone()))
                .with("profile_id", profile_value(code.profile_id))
                .with("client_id", Value::String(code.client_id.clone()))
                .with("redirect_uri", Value::String(code.redirect_uri.clone()))
                .with("scopes", texts(&code.scopes))
                .with("code_challenge", opt_text(code.code_challenge.as_deref()))
                .with("nonce", opt_text(code.nonce.as_deref()))
                .with("expires_at", time(code.expires_at))
                .with("created_at", time(code.created_at))
                .with("used", Value::Bool(code.used))
                .with(
                    "session_id",
                    code.session_id.map_or(Value::Null, session_value),
                )
                .with("resource_id", uuid(code.resource.as_uuid())),
            Some(&code.authentication),
        )?,
    )?;
    Ok(())
}

/// Store generation `stored` in `tx`, with where it stands.
fn insert_stored_generation(tx: &Statements<'_>, stored: &StoredNativeGeneration) -> SidResult<()> {
    insert_generation(tx, &stored.generation)?;
    if let NativeGenerationState::Rotated {
        exchange,
        successor,
        redeliver_until,
        sealed,
    } = &stored.state
    {
        tx.run(
            "MATCH (g:SidNativeGeneration) WHERE g.id = $id
             SET g.exchange = $exchange, g.successor_id = $successor,
                 g.redeliver_until = $until, g.sealed = $sealed",
            Params::default()
                .with("id", uuid(&stored.generation.id))
                .with("exchange", Value::Binary(exchange.as_bytes().to_vec()))
                .with("successor", uuid(successor))
                .with("until", time(*redeliver_until))
                .with("sealed", sealed.clone().map_or(Value::Null, Value::Binary)),
        )?;
    }
    Ok(())
}

/// A sign-in proof the transaction keeps across its runs.
enum OwnedProof {
    Credential(sid_core::models::CredentialFence),
    UpstreamLink(sid_core::models::UpstreamLinkFence),
    Assignment(sid_core::models::PrincipalAssignmentFence),
    Reference(
        sid_core::models::PrincipalAssignmentFence,
        sid_core::models::admitted_disclosure::AdmittedDisclosure,
    ),
}

impl From<SignInProof<'_>> for OwnedProof {
    fn from(proof: SignInProof<'_>) -> Self {
        match proof {
            SignInProof::Credential(fence) => Self::Credential(fence.clone()),
            SignInProof::UpstreamLink(link) => Self::UpstreamLink(link.clone()),
            SignInProof::Assignment(fence) => Self::Assignment(fence),
            SignInProof::Reference { assignment, kept } => {
                Self::Reference(assignment, kept.clone())
            }
        }
    }
}

impl OwnedProof {
    fn borrow(&self) -> SignInProof<'_> {
        match self {
            Self::Credential(fence) => SignInProof::Credential(fence),
            Self::UpstreamLink(link) => SignInProof::UpstreamLink(link),
            Self::Assignment(fence) => SignInProof::Assignment(*fence),
            Self::Reference(assignment, kept) => SignInProof::Reference {
                assignment: *assignment,
                kept,
            },
        }
    }
}
