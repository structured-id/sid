// SPDX-License-Identifier: AGPL-3.0-only
//! How accounts come to exist, in CoordiNode: the enrollment policy, the
//! bootstrap policy and the first-administrator claim, invites and the
//! registrations that used them, registration sources, and registration.
//!
//! The enrollment and bootstrap policies are one node each from the start,
//! so what a registration or a claim decides by is held for its commit: a
//! policy changed meanwhile refuses it. Consuming the claim deletes its
//! node, so of concurrent consumers one commits. Spending an invite moves
//! its use count, so concurrent registrations spend it exactly.

use coordinode_core::graph::types::Value;
use jiff::Timestamp;
use sid_core::enrollment::EnrollmentDenialReason;
use sid_core::models::{
    AuditEntry, BootstrapPolicy, CentralAdoption, CredentialId, EnrollmentGate, EnrollmentPolicy,
    InstanceSecret, Invite, InviteConfig, InviteCreator, InviteDisplay, InviteFilter, InviteId,
    InviteReceiver, InviteRedemption, MachineUserId, MutationContext, NewRegistration,
    PresentedInvite, ProfileId, ReceivedInvitation, RegistrationSource, RegistrationSourceType,
    RegistrationTarget, SourceRecording, UtmParams,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::{
    CoordinodeBackend, Decision, Params, Row, Statements, finalize, get_bool, get_bytes, get_count,
    get_id, get_int, get_opt_bytes, get_opt_id, get_opt_text, get_opt_time, get_opt_uuid,
    get_parsed, get_text, get_texts, get_time, hold_first, key, opt_text, opt_time, opt_uuid,
    sorted_page, texts, time, uuid,
};

/// The scope both installation policies are recorded under.
const SCOPE: &str = "installation";

const INVITE: &str = "i.id AS id, i.code AS code, i.created_by AS created_by,
    i.created_by_machine AS created_by_machine, i.created_by_name AS created_by_name,
    i.metadata_keys AS metadata_keys, i.metadata_values AS metadata_values,
    i.max_uses AS max_uses, i.use_count AS use_count, i.expires_at AS expires_at,
    i.active AS active, i.page_url AS page_url, i.application_id AS application_id,
    i.page_registration AS page_registration,
    i.receiver_organization AS receiver_organization, i.receiver_site AS receiver_site,
    i.mailbox_confirmed_at AS mailbox_confirmed_at, i.display_inviter AS display_inviter,
    i.display_destination AS display_destination, i.created_at AS created_at";

const SOURCE: &str = "s.profile_id AS profile_id, s.source_type AS source_type,
    s.source_id AS source_id, s.referrer_id AS referrer_id, s.utm_source AS utm_source,
    s.utm_medium AS utm_medium, s.utm_campaign AS utm_campaign, s.utm_term AS utm_term,
    s.utm_content AS utm_content, s.client_id AS client_id, s.created_at AS created_at";

const RECEIVED: &str = "r.profile_id AS profile_id, r.invite_id AS invite_id,
    r.received_at AS received_at, r.dismissed AS dismissed";

fn received(row: &Row) -> SidResult<ReceivedInvitation> {
    Ok(ReceivedInvitation {
        invite_id: get_id(row, "invite_id")?,
        profile_id: get_id(row, "profile_id")?,
        received_at: get_time(row, "received_at")?,
        dismissed: get_bool(row, "dismissed")?,
    })
}

fn scope() -> Value {
    Value::String(SCOPE.into())
}

fn bin(bytes: &[u8; 16]) -> Value {
    Value::Binary(bytes.to_vec())
}

fn count(value: i64, name: &str) -> SidResult<u32> {
    u32::try_from(value).map_err(|_| SidError::Storage(format!("{name}: {value}")))
}

/// Create the installation's policy nodes of an empty store: the enrollment
/// policy not yet set, the installation self-managed.
pub(super) fn init_policies(tx: &Statements<'_>) -> SidResult<Decision<()>> {
    let mut created = false;
    for (label, properties) in [
        ("SidEnrollmentPolicy", "stored: false, revision: 0"),
        ("SidBootstrapPolicy", "central: false"),
    ] {
        let found = tx.run(
            &format!("MATCH (p:{label}) WHERE p.scope = $scope RETURN p.scope AS scope"),
            Params::default().with("scope", scope()),
        )?;
        if found.is_empty() {
            tx.run(
                &format!("CREATE (p:{label} {{scope: $scope, {properties}}})"),
                Params::default().with("scope", scope()),
            )?;
            created = true;
        }
    }
    Ok(if created {
        Decision::Commit(())
    } else {
        Decision::Abandon(())
    })
}

// === Policies ===

/// The stored enrollment policy, held for the open transaction: a change
/// committed meanwhile refuses what was decided by it. `None` while it was
/// never set, which is the defaults.
fn held_enrollment_policy(tx: &Statements<'_>) -> SidResult<Option<EnrollmentPolicy>> {
    let rows = tx.run(
        "MATCH (p:SidEnrollmentPolicy) WHERE p.scope = $scope
         RETURN id(p) AS node, p.stored AS stored, p.mode AS mode,
                p.allowed_domains AS allowed_domains, p.track_source AS track_source,
                p.invite_default_max_uses AS max_uses,
                p.invite_default_expiry_hours AS expiry_hours",
        Params::default().with("scope", scope()),
    )?;
    if !hold_first(tx, &rows)? {
        return Err(SidError::Storage("enrollment policy node missing".into()));
    }
    let row = &rows[0];
    if !get_bool(row, "stored")? {
        return Ok(None);
    }
    Ok(Some(EnrollmentPolicy {
        mode: get_parsed(row, "mode")?,
        invite: InviteConfig {
            default_max_uses: count(get_int(row, "max_uses")?, "invite max uses")?,
            default_expiry_hours: count(get_int(row, "expiry_hours")?, "invite expiry")?,
        },
        allowed_domains: get_texts(row, "allowed_domains")?,
        track_source: get_bool(row, "track_source")?,
    }))
}

/// How many times the enrollment policy was committed, held for the open
/// transaction: a change committed meanwhile refuses the one counting on it,
/// so two changes never take the same revision.
fn held_enrollment_policy_revision(tx: &Statements<'_>) -> SidResult<u64> {
    let rows = tx.run(
        "MATCH (p:SidEnrollmentPolicy) WHERE p.scope = $scope
         RETURN id(p) AS node, p.revision AS revision",
        Params::default().with("scope", scope()),
    )?;
    if !hold_first(tx, &rows)? {
        return Err(SidError::Storage("enrollment policy node missing".into()));
    }
    u64::try_from(get_int(&rows[0], "revision")?)
        .map_err(|e| SidError::Storage(format!("stored enrollment policy revision: {e}")))
}

/// Whether the installation is centrally managed, held for the open
/// transaction: an adoption committed meanwhile refuses what was decided.
fn held_central(tx: &Statements<'_>) -> SidResult<bool> {
    let rows = tx.run(
        "MATCH (p:SidBootstrapPolicy) WHERE p.scope = $scope
         RETURN id(p) AS node, p.central AS central",
        Params::default().with("scope", scope()),
    )?;
    if !hold_first(tx, &rows)? {
        return Err(SidError::Storage("bootstrap policy node missing".into()));
    }
    get_bool(&rows[0], "central")
}

/// The installation's prepared administrative account and whether its claim
/// was completed, held for the commit and kept on the bootstrap node; `None`
/// until one is prepared.
fn held_work(tx: &Statements<'_>) -> SidResult<Option<sid_core::models::AdministrativeWork>> {
    let rows = tx.run(
        "MATCH (p:SidBootstrapPolicy) WHERE p.scope = $scope
         RETURN id(p) AS node, p.administrative_work AS work, p.work_claimed AS claimed,
                p.work_holder AS holder",
        Params::default().with("scope", scope()),
    )?;
    if !hold_first(tx, &rows)? {
        return Err(SidError::Storage("bootstrap policy node missing".into()));
    }
    // `work_claimed` is written with the account, so it is read only then.
    get_opt_id::<ProfileId>(&rows[0], "work")?
        .map(|profile| {
            Ok(sid_core::models::AdministrativeWork {
                profile,
                claimed: get_bool(&rows[0], "claimed")?,
                holder: get_opt_id::<ProfileId>(&rows[0], "holder")?,
            })
        })
        .transpose()
}

/// The installation's Work created by an administrator's step while it holds
/// no principal: nobody can sign in to it yet, so it administers nothing for
/// the last-administrator guard. Read without holding: a principal written
/// meanwhile only makes the guard count one administrator fewer.
pub(super) fn unenrolled_work(tx: &Statements<'_>) -> SidResult<Option<ProfileId>> {
    let rows = tx.run(
        "MATCH (p:SidBootstrapPolicy) WHERE p.scope = $scope
         RETURN p.administrative_work AS work, p.work_holder AS holder",
        Params::default().with("scope", scope()),
    )?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let (Some(work), Some(_)) = (
        get_opt_id::<ProfileId>(row, "work")?,
        get_opt_id::<ProfileId>(row, "holder")?,
    ) else {
        return Ok(None);
    };
    let signed_in = tx.run(
        "MATCH (p:SidPrincipal) WHERE p.assigned_profile_id = $work RETURN p.id AS id LIMIT 1",
        Params::default().with("work", bin(work.as_bytes())),
    )?;
    Ok(signed_in.is_empty().then_some(work))
}

/// Store `work` as the installation's administrative account.
fn store_work(tx: &Statements<'_>, work: sid_core::models::AdministrativeWork) -> SidResult<()> {
    tx.run(
        "MATCH (p:SidBootstrapPolicy) WHERE p.scope = $scope
         SET p.administrative_work = $work, p.work_claimed = $claimed, p.claimed_at = $at,
             p.work_holder = $holder",
        Params::default()
            .with("scope", scope())
            .with("work", bin(work.profile.as_bytes()))
            .with("claimed", Value::Bool(work.claimed))
            .with(
                "holder",
                work.holder
                    .map_or(Value::Null, |holder| bin(holder.as_bytes())),
            )
            .with(
                "at",
                if work.claimed {
                    time(Timestamp::now())
                } else {
                    Value::Null
                },
            ),
    )?;
    Ok(())
}

/// Complete the claim of the prepared account `profile`. `false`, with
/// nothing written, unless `profile` is the prepared account and its claim
/// is still open.
fn complete_claim(tx: &Statements<'_>, profile: ProfileId) -> SidResult<bool> {
    match held_work(tx)? {
        Some(work) if work.profile == profile && !work.claimed => {
            store_work(
                tx,
                sid_core::models::AdministrativeWork {
                    claimed: true,
                    ..work
                },
            )?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Refuse storing an administrator claim on a centrally managed
/// installation, held for the commit: it never offers a local claim.
pub(super) fn check_claim_allowed(tx: &Statements<'_>, secret: InstanceSecret) -> SidResult<()> {
    if secret == InstanceSecret::AdminClaim && held_central(tx)? {
        return Err(SidError::InvalidState(
            "centrally managed installation: no administrator claim".into(),
        ));
    }
    Ok(())
}

/// Consume the stored administrator claim when it is `sealed` and the
/// installation is self-managed; whether it was consumed.
fn consume_claim(tx: &Statements<'_>, sealed: &[u8]) -> SidResult<bool> {
    if held_central(tx)? {
        return Ok(false);
    }
    let rows = tx.run(
        "MATCH (s:SidInstanceSecret) WHERE s.name = $name RETURN s.sealed AS sealed",
        Params::default().with(
            "name",
            Value::String(InstanceSecret::AdminClaim.as_str().into()),
        ),
    )?;
    let matches = rows
        .first()
        .map(|row| get_bytes(row, "sealed"))
        .transpose()?
        .is_some_and(|stored| stored == sealed);
    if !matches {
        return Ok(false);
    }
    delete_claim(tx)?;
    Ok(true)
}

fn delete_claim(tx: &Statements<'_>) -> SidResult<()> {
    tx.run(
        "MATCH (s:SidInstanceSecret) WHERE s.name = $name DETACH DELETE s",
        Params::default().with(
            "name",
            Value::String(InstanceSecret::AdminClaim.as_str().into()),
        ),
    )?;
    Ok(())
}

// === Invites ===

fn invite(row: &Row) -> SidResult<Invite> {
    let id: InviteId = get_id(row, "id")?;
    let created_by = match (
        get_opt_id::<ProfileId>(row, "created_by")?,
        get_opt_id::<MachineUserId>(row, "created_by_machine")?,
    ) {
        (Some(profile), None) => InviteCreator::Profile(profile),
        (None, Some(machine)) => InviteCreator::MachineUser(machine),
        _ => {
            return Err(SidError::Storage(format!(
                "invite {id} names no single creator"
            )));
        }
    };
    let (keys, values) = (
        get_texts(row, "metadata_keys")?,
        get_texts(row, "metadata_values")?,
    );
    if keys.len() != values.len() {
        return Err(SidError::Storage(format!("invite {id} metadata")));
    }
    Ok(Invite {
        id,
        code: get_text(row, "code")?,
        created_by,
        created_by_name: get_text(row, "created_by_name")?,
        metadata: keys.into_iter().zip(values).collect(),
        max_uses: count(get_int(row, "max_uses")?, "max_uses")?,
        use_count: count(get_int(row, "use_count")?, "use_count")?,
        expires_at: get_opt_time(row, "expires_at")?,
        active: get_bool(row, "active")?,
        page: crate::stored_page::optional_page(
            get_opt_text(row, "page_url")?.as_deref(),
            get_opt_id(row, "application_id")?,
            get_opt_uuid(row, "page_registration")?,
        )?,
        display: InviteDisplay::from_columns(
            get_opt_text(row, "display_inviter")?,
            get_opt_text(row, "display_destination")?,
        )?,
        receiver: InviteReceiver::from_columns(
            get_opt_uuid(row, "receiver_organization")?,
            get_opt_uuid(row, "receiver_site")?,
        )?,
        mailbox_confirmed_at: get_opt_time(row, "mailbox_confirmed_at")?,
        created_at: get_time(row, "created_at")?,
    })
}

/// The invite whose code is `code`, ignoring case and surrounding space.
fn invite_by_code(tx: &Statements<'_>, code: &str) -> SidResult<Option<Invite>> {
    let rows = tx.run(
        &format!("MATCH (i:SidInvite) WHERE i.code_key = $code RETURN {INVITE}"),
        Params::default().with("code", Value::String(code.trim().to_uppercase())),
    )?;
    rows.first().map(invite).transpose()
}

/// Spend one use of the invite `filter` (over `i`, with `$value`) selects
/// while it is usable; the invite after the use, or `None` when it was not.
fn spend(tx: &Statements<'_>, filter: &str, value: Value) -> SidResult<Option<Invite>> {
    let rows = tx.run(
        &format!("MATCH (i:SidInvite) WHERE {filter} RETURN {INVITE}"),
        Params::default().with("value", value),
    )?;
    let Some(stored) = rows.first().map(invite).transpose()? else {
        return Ok(None);
    };
    if !stored.is_usable() {
        return Ok(None);
    }
    // Written at the read count: a use committed meanwhile conflicts.
    let used = tx.run(
        &format!(
            "MATCH (i:SidInvite) WHERE i.id = $id AND i.use_count = $count
             SET i.use_count = i.use_count + 1 RETURN {INVITE}"
        ),
        Params::default()
            .with("id", uuid(stored.id.as_uuid()))
            .with("count", Value::Int(i64::from(stored.use_count))),
    )?;
    used.first().map(invite).transpose()
}

/// Use up the mailbox confirmation of the invite `id` while the invite is
/// usable; `false` when it was used before or the invite ended.
fn use_mailbox_confirmation(tx: &Statements<'_>, id: InviteId) -> SidResult<bool> {
    let rows = tx.run(
        &format!("MATCH (i:SidInvite) WHERE i.id = $id RETURN {INVITE}"),
        Params::default().with("id", uuid(id.as_uuid())),
    )?;
    let Some(stored) = rows.first().map(invite).transpose()? else {
        return Ok(false);
    };
    if !stored.is_usable() || stored.mailbox_confirmed_at.is_some() {
        return Ok(false);
    }
    // Both of two concurrent registrations write this property: one commits,
    // the other conflicts, runs again and reads it used.
    tx.run(
        "MATCH (i:SidInvite) WHERE i.id = $id SET i.mailbox_confirmed_at = $now",
        Params::default()
            .with("id", uuid(id.as_uuid()))
            .with("now", time(Timestamp::now())),
    )?;
    Ok(true)
}

/// Admit a self-registration in `tx`: decide it by the policy stored now
/// and spend its invite when the mode asks for one, recording that use in
/// the invite's audit chain as `registration`'s actor; returns the source
/// that policy records (`given`, when the registration names its own) and
/// the invite spent.
fn admit(
    tx: &Statements<'_>,
    gate: &EnrollmentGate,
    given: Option<&RegistrationSource>,
    registration: &AuditEntry,
) -> SidResult<(Option<RegistrationSource>, Option<InviteId>)> {
    let admission = gate
        .admit(held_enrollment_policy(tx)?)
        .map_err(SidError::RegistrationRestricted)?;
    // Before the use below, which may be the invite's last.
    if let Some(id) = gate.mailbox_confirmed_by {
        if !use_mailbox_confirmation(tx, id)? {
            return Err(SidError::RegistrationRestricted(
                EnrollmentDenialReason::InviteInvalid,
            ));
        }
        super::audit::append(
            tx,
            &format!("invite:{id}"),
            crate::invite_mailbox_entry(registration, id),
            Timestamp::now(),
        )?;
    }
    let Some(presented) = admission.invite else {
        return Ok((admission.source(given, None), None));
    };
    let (filter, value) = match presented {
        PresentedInvite::Code(code) => (
            "i.code_key = $value",
            Value::String(code.trim().to_uppercase()),
        ),
        PresentedInvite::ConfirmedHolder(id) => ("i.id = $value", uuid(id.as_uuid())),
    };
    let Some(spent) = spend(tx, filter, value)? else {
        return Err(SidError::RegistrationRestricted(
            EnrollmentDenialReason::InviteInvalid,
        ));
    };
    super::audit::append(
        tx,
        &format!("invite:{}", spent.id),
        crate::invite_use_entry(registration, spent.id),
        Timestamp::now(),
    )?;
    Ok((admission.source(given, Some(spent.id)), Some(spent.id)))
}

// === Registration sources ===

fn source(row: &Row) -> SidResult<RegistrationSource> {
    Ok(RegistrationSource {
        source_type: get_parsed(row, "source_type")?,
        source_id: get_text(row, "source_id")?,
        referrer_id: get_opt_bytes(row, "referrer_id")?
            .map(|b| ProfileId::from_slice(&b))
            .transpose()
            .map_err(|e| SidError::Storage(format!("referrer: {e}")))?,
        utm: UtmParams {
            source: get_text(row, "utm_source")?,
            medium: get_text(row, "utm_medium")?,
            campaign: get_text(row, "utm_campaign")?,
            term: get_text(row, "utm_term")?,
            content: get_text(row, "utm_content")?,
        },
        client_id: get_opt_text(row, "client_id")?,
        created_at: get_time(row, "created_at")?,
    })
}

/// Record where `profile` came from in `tx`; a referrer that is not stored
/// is refused, and held for the commit when it is.
fn insert_source(tx: &Statements<'_>, profile: ProfileId, s: &RegistrationSource) -> SidResult<()> {
    if let Some(referrer) = s.referrer_id {
        let held = tx.run(
            "MATCH (p:SidProfile) WHERE p.id = $id RETURN id(p) AS node",
            Params::default().with("id", bin(referrer.as_bytes())),
        )?;
        if !hold_first(tx, &held)? {
            return Err(SidError::NotFound(format!("referrer {referrer}")));
        }
    }
    tx.run(
        "CREATE (s:SidRegistrationSource {profile_id: $profile_id, source_type: $source_type,
            source_id: $source_id, referrer_id: $referrer_id, utm_source: $utm_source,
            utm_medium: $utm_medium, utm_campaign: $utm_campaign, utm_term: $utm_term,
            utm_content: $utm_content, client_id: $client_id, created_at: $created_at})",
        Params::default()
            .with("profile_id", bin(profile.as_bytes()))
            .with("source_type", Value::String(s.source_type.as_str().into()))
            .with("source_id", Value::String(s.source_id.clone()))
            .with(
                "referrer_id",
                s.referrer_id.map_or(Value::Null, |r| bin(r.as_bytes())),
            )
            .with("utm_source", Value::String(s.utm.source.clone()))
            .with("utm_medium", Value::String(s.utm.medium.clone()))
            .with("utm_campaign", Value::String(s.utm.campaign.clone()))
            .with("utm_term", Value::String(s.utm.term.clone()))
            .with("utm_content", Value::String(s.utm.content.clone()))
            .with("client_id", opt_text(s.client_id.as_deref()))
            .with("created_at", time(s.created_at)),
    )?;
    Ok(())
}

/// Delete in `tx` where `profile` came from and the invite uses it made.
pub(super) fn delete_profile_records(tx: &Statements<'_>, profile: ProfileId) -> SidResult<()> {
    for query in [
        "MATCH (s:SidRegistrationSource) WHERE s.profile_id = $id DETACH DELETE s",
        "MATCH (r:SidInviteRedemption) WHERE r.profile_id = $id DETACH DELETE r",
        "MATCH (r:SidReceivedInvitation) WHERE r.profile_id = $id DETACH DELETE r",
    ] {
        tx.run(query, Params::default().with("id", bin(profile.as_bytes())))?;
    }
    Ok(())
}

/// The sources recorded since `since`.
fn sources_since(tx: &Statements<'_>, since: Timestamp) -> SidResult<Vec<RegistrationSource>> {
    let rows = tx.run(
        &format!("MATCH (s:SidRegistrationSource) WHERE s.created_at >= $since RETURN {SOURCE}"),
        Params::default().with("since", time(since)),
    )?;
    rows.iter().map(source).collect()
}

// === Registration ===

/// Commit `registration` in `tx`, as the storage contract states it.
pub(super) fn register(
    tx: &Statements<'_>,
    registration: &NewRegistration,
    audit: &AuditEntry,
) -> SidResult<()> {
    let NewRegistration {
        profile,
        principal,
        email,
        phone,
        credential,
        source,
        target,
        history,
        enrollment,
        source_recording,
        webauthn_user_handle,
    } = registration;
    if principal.profile_id != profile.id {
        return Err(SidError::Validation(
            "a registration's principal names its own profile".into(),
        ));
    }
    // The first factor of an assigned account goes only to a local account
    // without one. Taking the profile's turn makes concurrent commits for it
    // conflict, so the one that runs again sees the first one's principal.
    if *target == RegistrationTarget::AssignedAccount {
        let local = super::profile::get(tx, profile.id)?.is_some_and(|p| p.profile_type.is_local());
        if local {
            super::profile::claim_profile(tx, profile.id)?;
        }
        if !local
            || !super::principal::held_by(tx, profile.id)?.is_empty()
            || super::credential::held_by_profile(tx, profile.id)?
        {
            return Err(SidError::InvalidState(
                "the account already has a sign-in factor".into(),
            ));
        }
    }
    // A self-registration records the source its admitting policy decides;
    // one recorded while tracked asks the policy in force now.
    let (source, spent) = match (enrollment, source_recording) {
        (Some(gate), _) => admit(tx, gate, source.as_ref(), audit)?,
        (None, SourceRecording::WhilePolicyTracks) => {
            let tracks = held_enrollment_policy(tx)?.map_or(
                sid_core::models::security_policy::CE_ENROLLMENT_TRACK_SOURCE,
                |p| p.track_source,
            );
            (source.clone().filter(|_| tracks), None)
        }
        (None, SourceRecording::AsGiven) => (source.clone(), None),
    };

    // The first administrator's registration consumes the claim first; a
    // refusal drops the transaction with nothing written.
    // The claim enrolls the account the installation prepared and no other;
    // an installation claimed before stays claimed, whoever administers it now.
    if let RegistrationTarget::InstanceClaim(claim) = target
        && (!consume_claim(tx, claim)?
            || super::rbac::administrator_exists(tx, None)?
            || !complete_claim(tx, profile.id)?)
    {
        return Err(SidError::InvalidState(
            "the installation has no open administrator claim".into(),
        ));
    }

    // The principal decides a registration race: a taken identifier drops
    // the transaction with nothing written.
    if super::principal::by_value(tx, principal.principal_type, &principal.value)?.is_some() {
        return Err(SidError::Conflict("principal already registered".into()));
    }
    // The claim completes the profile the installation prepared; an assigned
    // account keeps its profile and its roles; any other registration creates
    // its profile.
    match target {
        RegistrationTarget::InstanceClaim(_) => {
            if !super::profile::update(tx, profile)? {
                return Err(SidError::InvalidState(
                    "the installation has no open administrator claim".into(),
                ));
            }
            super::rbac::grant_installation_administrator(tx, profile.id, Some(profile.id))?;
        }
        RegistrationTarget::AssignedAccount => {}
        RegistrationTarget::NewProfile => {
            super::profile::insert(tx, profile)?;
            // A federated record answers to the subject it was received under.
            if !profile.profile_type.is_local() {
                super::profile::reserve_subject(tx, registration.received_subject()?, profile.id)?;
            }
        }
    }
    if let Some(email) = email {
        super::profile::insert_email(tx, email)?;
    }
    if let Some(phone) = phone {
        super::profile::insert_phone(tx, phone)?;
    }
    // A new identifier is first used here: it is assigned to the registrant.
    super::principal::bind(tx, principal)?;
    if let Some(credential) = credential {
        super::credential::insert(tx, credential)?;
    }
    if let Some(user_handle) = webauthn_user_handle {
        super::credential::insert_new_handle(tx, profile.id, user_handle)?;
    }
    // The invite this registration spent names the Profile it created and
    // the credential it installed.
    if let Some(invite) = spent {
        tx.run(
            "CREATE (r:SidInviteRedemption {pair: $pair, invite_id: $invite,
                profile_id: $profile, credential_id: $credential, redeemed_at: $now})",
            Params::default()
                .with("pair", key(&[invite.as_bytes(), profile.id.as_bytes()])?)
                .with("invite", uuid(invite.as_uuid()))
                .with("profile", bin(profile.id.as_bytes()))
                .with(
                    "credential",
                    credential.as_ref().map_or(Value::Null, |c| uuid(&c.id.0)),
                )
                .with("now", time(Timestamp::now())),
        )?;
    }
    // A new owner has no history: nothing can have moved it, so a refusal
    // here is the caller's error, not a lost race.
    if let Some(history) = history
        && !super::credential::apply_history(tx, history)?
    {
        return Err(SidError::Conflict(
            "the new profile already has password history".into(),
        ));
    }
    if let Some(source) = &source {
        insert_source(tx, profile.id, source)?;
    }
    Ok(())
}

impl CoordinodeBackend {
    pub(super) async fn register_profile(
        &self,
        registration: &NewRegistration,
        ctx: MutationContext,
    ) -> SidResult<()> {
        registration.check_reference()?;
        let registration = registration.clone();
        let chain = format!("profile:{}", registration.profile.id);
        self.transaction(move |tx| {
            register(tx, &registration, &ctx.audit)?;
            finalize(tx, &chain, ctx.clone())?;
            Ok(Decision::Commit(()))
        })
        .await
    }

    // === Policies and the claim ===

    pub(super) async fn bootstrap_policy(&self) -> SidResult<BootstrapPolicy> {
        self.read(|tx| {
            Ok(if held_central(tx)? {
                BootstrapPolicy::CentrallyManaged
            } else {
                BootstrapPolicy::SelfManaged
            })
        })
        .await
    }

    pub(super) async fn adopt_central_management(
        &self,
        ctx: MutationContext,
    ) -> SidResult<CentralAdoption> {
        self.transaction(move |tx| {
            delete_claim(tx)?;
            if held_central(tx)? {
                // The removal of a stale claim stands either way.
                return Ok(Decision::Commit(CentralAdoption::AlreadyCentral));
            }
            if super::rbac::administrator_exists(tx, None)? {
                return Ok(Decision::Abandon(CentralAdoption::LocalAdministrator));
            }
            tx.run(
                "MATCH (p:SidBootstrapPolicy) WHERE p.scope = $scope
                 SET p.central = true, p.adopted_at = $now",
                Params::default()
                    .with("scope", scope())
                    .with("now", time(Timestamp::now())),
            )?;
            finalize(tx, "installation:bootstrap_policy", ctx.clone())?;
            Ok(Decision::Commit(CentralAdoption::Adopted))
        })
        .await
    }

    pub(super) async fn enrollment_policy(&self) -> SidResult<Option<EnrollmentPolicy>> {
        self.read(held_enrollment_policy).await
    }

    pub(super) async fn enrollment_policy_revision(&self) -> SidResult<u64> {
        self.read(held_enrollment_policy_revision).await
    }

    pub(super) async fn set_enrollment_policy(
        &self,
        policy: &EnrollmentPolicy,
        ctx: MutationContext,
    ) -> SidResult<()> {
        if policy.mode == sid_core::models::EnrollmentMode::DomainRestricted
            && policy.allowed_domains.is_empty()
        {
            return Err(SidError::Validation(
                "a domain-restricted enrollment mode needs an allowed domain".into(),
            ));
        }
        let policy = policy.clone();
        self.mutate(
            "installation:enrollment_policy".to_owned(),
            ctx,
            move |tx| {
                let revision = held_enrollment_policy_revision(tx)?
                    .checked_add(1)
                    .and_then(|next| i64::try_from(next).ok())
                    .ok_or_else(|| {
                        SidError::Storage("enrollment policy revision out of range".into())
                    })?;
                tx.run(
                    "MATCH (p:SidEnrollmentPolicy) WHERE p.scope = $scope
                 SET p.stored = true, p.mode = $mode, p.allowed_domains = $domains,
                     p.track_source = $track_source, p.invite_default_max_uses = $max_uses,
                     p.invite_default_expiry_hours = $expiry_hours, p.revision = $revision,
                     p.updated_at = $now",
                    Params::default()
                        .with("scope", scope())
                        .with("revision", Value::Int(revision))
                        .with("mode", Value::String(policy.mode.as_str().into()))
                        .with("domains", texts(&policy.allowed_domains))
                        .with("track_source", Value::Bool(policy.track_source))
                        .with(
                            "max_uses",
                            Value::Int(i64::from(policy.invite.default_max_uses)),
                        )
                        .with(
                            "expiry_hours",
                            Value::Int(i64::from(policy.invite.default_expiry_hours)),
                        )
                        .with("now", time(Timestamp::now())),
                )?;
                Ok(())
            },
        )
        .await
    }

    pub(super) async fn administrative_work(
        &self,
    ) -> SidResult<Option<sid_core::models::AdministrativeWork>> {
        self.read(held_work).await
    }

    pub(super) async fn prepare_administrative_work(
        &self,
        candidate: &sid_core::models::Profile,
        ctx: MutationContext,
    ) -> SidResult<ProfileId> {
        let candidate = candidate.clone();
        self.transaction(move |tx| {
            if let Some(held) = held_work(tx)? {
                return Ok(Decision::Abandon(held.profile));
            }
            if held_central(tx)? {
                return Err(SidError::InvalidState(
                    "a centrally managed installation prepares no administrative account".into(),
                ));
            }
            // The empty profile and the record naming it, together.
            super::profile::insert(tx, &candidate)?;
            store_work(
                tx,
                sid_core::models::AdministrativeWork {
                    profile: candidate.id,
                    claimed: false,
                    holder: None,
                },
            )?;
            finalize(tx, "installation:claim", ctx.clone())?;
            Ok(Decision::Commit(candidate.id))
        })
        .await
    }

    pub(super) async fn create_installation_work(
        &self,
        candidate: &sid_core::models::Profile,
        holder: ProfileId,
        ctx: MutationContext,
    ) -> SidResult<sid_core::models::AdministrativeWork> {
        let candidate = candidate.clone();
        self.transaction(move |tx| {
            let held = held_work(tx)?;
            if let Some(held) = held
                && held.holder.is_some()
            {
                return Ok(Decision::Abandon(held));
            }
            let central = held_central(tx)?;
            match held {
                // A Work prepared for a claim that central management
                // adopted before anyone claimed it is taken by this step,
                // keeping its identifier.
                Some(prepared) if central && !prepared.claimed => {
                    let work = sid_core::models::AdministrativeWork {
                        holder: Some(holder),
                        ..prepared
                    };
                    store_work(tx, work)?;
                    super::rbac::grant_installation_administrator(tx, prepared.profile, None)?;
                    finalize(tx, "installation:work", ctx.clone())?;
                    return Ok(Decision::Commit(work));
                }
                Some(_) => {
                    return Err(SidError::InvalidState(
                        "the installation's Work was prepared for its claim".into(),
                    ));
                }
                None if !central => {
                    return Err(SidError::InvalidState(
                        "a self-managed installation prepares its Work for its claim".into(),
                    ));
                }
                None => {}
            }
            // The empty profile, the record naming it and its
            // administration, together.
            super::profile::insert(tx, &candidate)?;
            let work = sid_core::models::AdministrativeWork {
                profile: candidate.id,
                claimed: false,
                holder: Some(holder),
            };
            store_work(tx, work)?;
            super::rbac::grant_installation_administrator(tx, candidate.id, Some(candidate.id))?;
            finalize(tx, "installation:work", ctx.clone())?;
            Ok(Decision::Commit(work))
        })
        .await
    }

    pub(super) async fn import_administrative_work(
        &self,
        work: sid_core::models::AdministrativeWork,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.transaction(move |tx| {
            match held_work(tx)? {
                Some(held) if held == work => return Ok(Decision::Abandon(false)),
                // Prepared here, claimed in the snapshot: the claim is
                // completed.
                Some(held)
                    if held.profile == work.profile
                        && held.holder == work.holder
                        && !held.claimed => {}
                Some(_) => {
                    return Err(SidError::Conflict(
                        "the installation records another claim".into(),
                    ));
                }
                None => {}
            }
            store_work(tx, work)?;
            finalize(tx, "installation:claim", ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    // === Invites ===

    pub(super) async fn create_invites(
        &self,
        invites: &[Invite],
        ctx: MutationContext,
    ) -> SidResult<()> {
        let Some(first) = invites.first() else {
            return Ok(());
        };
        let chain = format!("invite:{}", first.id);
        let invites = invites.to_vec();
        self.mutate(chain, ctx, move |tx| {
            for i in &invites {
                let (creator, by_profile, by_machine) = match i.created_by {
                    InviteCreator::Profile(p) => ("SidProfile", bin(p.as_bytes()), Value::Null),
                    InviteCreator::MachineUser(m) => {
                        ("SidMachineUser", Value::Null, bin(m.as_bytes()))
                    }
                };
                let held = tx.run(
                    &format!("MATCH (c:{creator}) WHERE c.id = $id RETURN id(c) AS node"),
                    Params::default()
                        .with("id", Value::Binary(i.created_by.id().as_bytes().to_vec())),
                )?;
                if !hold_first(tx, &held)? {
                    return Err(SidError::NotFound("the invite's creator".into()));
                }
                let found = tx.run(
                    "MATCH (i:SidInvite) WHERE i.id = $id RETURN i.id AS id",
                    Params::default().with("id", uuid(i.id.as_uuid())),
                )?;
                if !found.is_empty() {
                    return Err(SidError::Conflict("invite already exists".into()));
                }
                let (keys, values): (Vec<String>, Vec<String>) = i
                    .metadata
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .unzip();
                tx.run(
                    "CREATE (i:SidInvite {id: $id, code: $code, code_key: $code_key,
                        created_by: $created_by, created_by_machine: $created_by_machine,
                        created_by_name: $created_by_name, metadata_keys: $keys,
                        metadata_values: $values, max_uses: $max_uses, use_count: $use_count,
                        expires_at: $expires_at, active: $active, page_url: $page_url,
                        application_id: $application_id,
                        page_registration: $page_registration,
                        receiver_organization: $receiver_organization,
                        receiver_site: $receiver_site,
                        mailbox_confirmed_at: $mailbox_confirmed_at,
                        display_inviter: $display_inviter,
                        display_destination: $display_destination,
                        created_at: $created_at})",
                    Params::default()
                        .with("id", uuid(i.id.as_uuid()))
                        .with("code", Value::String(i.code.clone()))
                        .with("code_key", Value::String(i.code.trim().to_uppercase()))
                        .with("created_by", by_profile)
                        .with("created_by_machine", by_machine)
                        .with("created_by_name", Value::String(i.created_by_name.clone()))
                        .with("keys", texts(&keys))
                        .with("values", texts(&values))
                        .with("max_uses", Value::Int(i64::from(i.max_uses)))
                        .with("use_count", Value::Int(i64::from(i.use_count)))
                        .with("expires_at", opt_time(i.expires_at))
                        .with("active", Value::Bool(i.active))
                        .with(
                            "page_url",
                            opt_text(i.page.as_ref().map(|p| p.url.as_str())),
                        )
                        .with(
                            "application_id",
                            opt_uuid(
                                i.page
                                    .as_ref()
                                    .and_then(|p| p.requested_for.as_ref())
                                    .map(|of| of.application.as_uuid()),
                            ),
                        )
                        .with(
                            "page_registration",
                            opt_uuid(i.page.as_ref().and_then(|p| p.registration()).as_ref()),
                        )
                        .with(
                            "receiver_organization",
                            opt_uuid(i.receiver.as_ref().map(|r| &r.organization)),
                        )
                        .with(
                            "receiver_site",
                            opt_uuid(i.receiver.as_ref().map(|r| &r.site)),
                        )
                        .with("mailbox_confirmed_at", opt_time(i.mailbox_confirmed_at))
                        .with(
                            "display_inviter",
                            opt_text(i.display.as_ref().map(|d| d.inviter_name.as_str())),
                        )
                        .with(
                            "display_destination",
                            opt_text(i.display.as_ref().map(|d| d.destination_name.as_str())),
                        )
                        .with("created_at", time(i.created_at)),
                )?;
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn get_invite(&self, id: InviteId) -> SidResult<Option<Invite>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (i:SidInvite) WHERE i.id = $id RETURN {INVITE}"),
                Params::default().with("id", uuid(id.as_uuid())),
            )?;
            rows.first().map(invite).transpose()
        })
        .await
    }

    pub(super) async fn get_invite_by_code(&self, code: &str) -> SidResult<Option<Invite>> {
        let code = code.to_owned();
        self.read(move |tx| invite_by_code(tx, &code)).await
    }

    /// The invites `filter` selects, newest first, then by id descending.
    async fn filtered_invites(&self, filter: &InviteFilter) -> SidResult<Vec<Invite>> {
        let filter = filter.clone();
        let all = self
            .read(|tx| {
                let rows = tx.run(
                    &format!("MATCH (i:SidInvite) RETURN {INVITE}"),
                    Params::default(),
                )?;
                rows.iter().map(invite).collect::<SidResult<Vec<_>>>()
            })
            .await?;
        // A substring of the code or the creator's name, ignoring ASCII case.
        let search = filter.search.as_deref().map(str::to_ascii_lowercase);
        let selected = all
            .into_iter()
            .filter(|i| filter.status.is_none_or(|s| i.status() == s))
            .filter(|i| {
                search.as_deref().is_none_or(|text| {
                    i.code.to_ascii_lowercase().contains(text)
                        || i.created_by_name.to_ascii_lowercase().contains(text)
                })
            })
            .collect();
        Ok(sorted_page(
            selected,
            |i| (std::cmp::Reverse(i.created_at), std::cmp::Reverse(i.id)),
            0,
            u64::MAX,
        ))
    }

    pub(super) async fn list_invites(
        &self,
        filter: &InviteFilter,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<Invite>> {
        let all = self.filtered_invites(filter).await?;
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(all.into_iter().skip(offset).take(limit).collect())
    }

    pub(super) async fn count_invites(&self, filter: &InviteFilter) -> SidResult<u64> {
        let all = self.filtered_invites(filter).await?;
        u64::try_from(all.len()).map_err(|_| SidError::Storage("invite count".into()))
    }

    pub(super) async fn list_invite_redemptions(
        &self,
        id: InviteId,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<InviteRedemption>> {
        self.read(move |tx| {
            let rows = tx.run(
                "MATCH (r:SidInviteRedemption) WHERE r.invite_id = $id
                 RETURN r.profile_id AS profile_id, r.credential_id AS credential_id,
                        r.redeemed_at AS redeemed_at",
                Params::default().with("id", uuid(id.as_uuid())),
            )?;
            let mut redemptions = Vec::with_capacity(rows.len());
            for row in &rows {
                // A credential deleted since names nothing.
                let credential_id = match get_opt_uuid(row, "credential_id")? {
                    Some(c) if super::credential::exists(tx, CredentialId(c))? => {
                        Some(CredentialId(c))
                    }
                    _ => None,
                };
                redemptions.push(InviteRedemption {
                    profile_id: get_id(row, "profile_id")?,
                    credential_id,
                    redeemed_at: get_time(row, "redeemed_at")?,
                });
            }
            Ok(sorted_page(
                redemptions,
                |r| (r.redeemed_at, r.profile_id),
                offset,
                limit,
            ))
        })
        .await
    }

    pub(super) async fn try_use_invite(
        &self,
        id: InviteId,
        ctx: MutationContext,
    ) -> SidResult<Option<Invite>> {
        self.transaction(move |tx| {
            // No use, nothing recorded.
            let Some(used) = spend(tx, "i.id = $value", uuid(id.as_uuid()))? else {
                return Ok(Decision::Abandon(None));
            };
            finalize(tx, &format!("invite:{id}"), ctx.clone())?;
            Ok(Decision::Commit(Some(used)))
        })
        .await
    }

    pub(super) async fn revoke_invite(&self, id: InviteId, ctx: MutationContext) -> SidResult<()> {
        self.mutate(format!("invite:{id}"), ctx, move |tx| {
            tx.run(
                "MATCH (i:SidInvite) WHERE i.id = $id SET i.active = false",
                Params::default().with("id", uuid(id.as_uuid())),
            )?;
            Ok(())
        })
        .await
    }

    pub(super) async fn keep_invite_receiver(
        &self,
        id: InviteId,
        receiver: InviteReceiver,
        ctx: MutationContext,
    ) -> SidResult<Option<InviteReceiver>> {
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!("MATCH (i:SidInvite) WHERE i.id = $id RETURN {INVITE}"),
                Params::default().with("id", uuid(id.as_uuid())),
            )?;
            let Some(held) = rows.first().map(invite).transpose()? else {
                return Ok(Decision::Abandon(None));
            };
            if held.receiver.is_some() {
                return Ok(Decision::Abandon(held.receiver));
            }
            tx.run(
                "MATCH (i:SidInvite) WHERE i.id = $id
                 SET i.receiver_organization = $organization, i.receiver_site = $site",
                Params::default()
                    .with("id", uuid(id.as_uuid()))
                    .with("organization", uuid(&receiver.organization))
                    .with("site", uuid(&receiver.site)),
            )?;
            finalize(tx, &format!("invite:{id}"), ctx.clone())?;
            Ok(Decision::Commit(Some(receiver)))
        })
        .await
    }

    // === Received invitations ===

    pub(super) async fn receive_invitation(
        &self,
        received: &ReceivedInvitation,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let r = received.clone();
        self.transaction(move |tx| {
            let pair = key(&[r.profile_id.as_bytes(), r.invite_id.as_bytes()])?;
            let held = tx.run(
                "MATCH (r:SidReceivedInvitation) WHERE r.pair = $pair RETURN r.pair AS pair",
                Params::default().with("pair", pair.clone()),
            )?;
            if !held.is_empty() {
                return Ok(Decision::Abandon(false));
            }
            super::profile::claim_profile(tx, r.profile_id)?;
            let invite = tx.run(
                "MATCH (i:SidInvite) WHERE i.id = $id RETURN i.id AS id",
                Params::default().with("id", uuid(r.invite_id.as_uuid())),
            )?;
            if invite.is_empty() {
                return Err(SidError::NotFound(
                    "the received invitation's invite".into(),
                ));
            }
            tx.run(
                "CREATE (r:SidReceivedInvitation {pair: $pair, profile_id: $profile,
                    invite_id: $invite, received_at: $at, dismissed: $dismissed})",
                Params::default()
                    .with("pair", pair)
                    .with("profile", bin(r.profile_id.as_bytes()))
                    .with("invite", uuid(r.invite_id.as_uuid()))
                    .with("at", time(r.received_at))
                    .with("dismissed", Value::Bool(r.dismissed)),
            )?;
            finalize(tx, &format!("invite:{}", r.invite_id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn list_received_invitations(
        &self,
        profile: ProfileId,
        offset: u64,
        limit: u64,
    ) -> SidResult<Vec<(ReceivedInvitation, Invite)>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (r:SidReceivedInvitation) WHERE r.profile_id = $id RETURN {RECEIVED}"
                ),
                Params::default().with("id", bin(profile.as_bytes())),
            )?;
            let mut listed = Vec::with_capacity(rows.len());
            for row in &rows {
                let received = received(row)?;
                if received.dismissed {
                    continue;
                }
                let found = tx.run(
                    &format!("MATCH (i:SidInvite) WHERE i.id = $id RETURN {INVITE}"),
                    Params::default().with("id", uuid(received.invite_id.as_uuid())),
                )?;
                if let Some(invite) = found.first().map(invite).transpose()?
                    && invite.is_usable()
                {
                    listed.push((received, invite));
                }
            }
            Ok(sorted_page(
                listed,
                |(r, _)| {
                    (
                        std::cmp::Reverse(r.received_at),
                        std::cmp::Reverse(r.invite_id),
                    )
                },
                offset,
                limit,
            ))
        })
        .await
    }

    pub(super) async fn dismiss_received_invitation(
        &self,
        profile: ProfileId,
        id: InviteId,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        self.transaction(move |tx| {
            let pair = key(&[profile.as_bytes(), id.as_bytes()])?;
            let held = tx.run(
                &format!("MATCH (r:SidReceivedInvitation) WHERE r.pair = $pair RETURN {RECEIVED}"),
                Params::default().with("pair", pair.clone()),
            )?;
            let Some(row) = held.first() else {
                return Ok(Decision::Abandon(false));
            };
            if received(row)?.dismissed {
                return Ok(Decision::Abandon(true));
            }
            tx.run(
                "MATCH (r:SidReceivedInvitation) WHERE r.pair = $pair SET r.dismissed = true",
                Params::default().with("pair", pair),
            )?;
            finalize(tx, &format!("profile:{profile}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn export_received_invitations(&self) -> SidResult<Vec<ReceivedInvitation>> {
        self.read(|tx| {
            let rows = tx.run(
                &format!("MATCH (r:SidReceivedInvitation) RETURN {RECEIVED}"),
                Params::default(),
            )?;
            let all = rows.iter().map(received).collect::<SidResult<Vec<_>>>()?;
            Ok(sorted_page(
                all,
                |r| (r.profile_id, r.invite_id),
                0,
                u64::MAX,
            ))
        })
        .await
    }

    pub(super) async fn purge_ended_received_invitations(&self) -> SidResult<u64> {
        let received = self.export_received_invitations().await?;
        let mut purged = 0;
        for r in received {
            // An ended invite never becomes usable again.
            if self
                .get_invite(r.invite_id)
                .await?
                .is_some_and(|invite| invite.is_usable())
            {
                continue;
            }
            purged += self
                .transaction(move |tx| {
                    let pair = key(&[r.profile_id.as_bytes(), r.invite_id.as_bytes()])?;
                    let gone = get_count(&tx.run(
                        "MATCH (r:SidReceivedInvitation) WHERE r.pair = $pair DETACH DELETE r
                         RETURN count(*) AS n",
                        Params::default().with("pair", pair),
                    )?)?;
                    Ok(Decision::Commit(gone))
                })
                .await?;
        }
        Ok(purged)
    }

    // === Registration sources ===

    pub(super) async fn get_registration_source(
        &self,
        profile: ProfileId,
    ) -> SidResult<Option<RegistrationSource>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (s:SidRegistrationSource) WHERE s.profile_id = $id RETURN {SOURCE}"
                ),
                Params::default().with("id", bin(profile.as_bytes())),
            )?;
            rows.first().map(source).transpose()
        })
        .await
    }

    pub(super) async fn import_registration_source(
        &self,
        profile: ProfileId,
        s: &RegistrationSource,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let s = s.clone();
        self.transaction(move |tx| {
            let held = tx.run(
                &format!(
                    "MATCH (s:SidRegistrationSource) WHERE s.profile_id = $id RETURN {SOURCE}"
                ),
                Params::default().with("id", bin(profile.as_bytes())),
            )?;
            if let Some(row) = held.first() {
                return crate::transfer_repeat(&source(row)?, &s, "registration source")
                    .map(Decision::Abandon);
            }
            super::profile::claim_profile(tx, profile)?;
            insert_source(tx, profile, &s)?;
            finalize(tx, &format!("profile:{profile}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn import_invite_redemption(
        &self,
        id: InviteId,
        r: &InviteRedemption,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let r = r.clone();
        self.transaction(move |tx| {
            let pair = key(&[id.as_bytes(), r.profile_id.as_bytes()])?;
            let held = tx.run(
                "MATCH (r:SidInviteRedemption) WHERE r.pair = $pair
                 RETURN r.profile_id AS profile_id, r.credential_id AS credential_id,
                        r.redeemed_at AS redeemed_at",
                Params::default().with("pair", pair.clone()),
            )?;
            if let Some(row) = held.first() {
                let credential_id = match get_opt_uuid(row, "credential_id")? {
                    Some(c) if super::credential::exists(tx, CredentialId(c))? => {
                        Some(CredentialId(c))
                    }
                    _ => None,
                };
                let stored = InviteRedemption {
                    profile_id: get_id(row, "profile_id")?,
                    credential_id,
                    redeemed_at: get_time(row, "redeemed_at")?,
                };
                return crate::transfer_repeat(&stored, &r, "invite redemption")
                    .map(Decision::Abandon);
            }
            super::profile::claim_profile(tx, r.profile_id)?;
            tx.run(
                "CREATE (r:SidInviteRedemption {pair: $pair, invite_id: $invite,
                    profile_id: $profile, credential_id: $credential, redeemed_at: $at})",
                Params::default()
                    .with("pair", pair)
                    .with("invite", uuid(id.as_uuid()))
                    .with("profile", bin(r.profile_id.as_bytes()))
                    .with(
                        "credential",
                        r.credential_id.map_or(Value::Null, |c| uuid(&c.0)),
                    )
                    .with("at", time(r.redeemed_at)),
            )?;
            finalize(tx, &format!("invite:{id}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn count_registrations_by_source(
        &self,
        since: Timestamp,
    ) -> SidResult<Vec<(RegistrationSourceType, u64)>> {
        let sources = self.read(move |tx| sources_since(tx, since)).await?;
        let mut counts =
            std::collections::BTreeMap::<&'static str, (RegistrationSourceType, u64)>::new();
        for s in sources {
            counts
                .entry(s.source_type.as_str())
                .or_insert((s.source_type, 0))
                .1 += 1;
        }
        Ok(counts.into_values().collect())
    }

    pub(super) async fn top_referrers(
        &self,
        since: Timestamp,
        limit: u64,
    ) -> SidResult<Vec<(ProfileId, u64)>> {
        let sources = self.read(move |tx| sources_since(tx, since)).await?;
        let mut counts = std::collections::BTreeMap::<ProfileId, u64>::new();
        for referrer in sources.iter().filter_map(|s| s.referrer_id) {
            *counts.entry(referrer).or_default() += 1;
        }
        // Most referrals first, then by id.
        Ok(sorted_page(
            counts.into_iter().collect(),
            |(id, n)| (std::cmp::Reverse(*n), *id),
            0,
            limit,
        ))
    }
}
