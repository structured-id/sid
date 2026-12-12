// SPDX-License-Identifier: AGPL-3.0-only
//! The directory in CoordiNode: profile metadata, personal access tokens,
//! the directory (SCIM) writes that change an account or a group in one
//! transaction, and the directory query.
//!
//! A metadata value is stored as a CoordiNode document, never as serialized
//! text. Creating a token takes its owner's turn, so the count of active
//! tokens it is checked against conflicts with a concurrent creation.

use coordinode_core::graph::types::Value;
use jiff::Timestamp;
use sid_core::models::directory_query::metadata_keys;
use sid_core::models::pat::{PatId, PatStatus, PersonalAccessToken};
use sid_core::models::{
    DirectoryAttribute as Attr, DirectoryFilter, DirectoryGroupWrite, DirectoryOperator as Op,
    DirectoryPage, DirectoryQuery, DirectoryResource, DirectoryRights, DirectorySource,
    DirectoryUserId, DirectoryUserWrite, DirectoryWriteMode, MutationContext, PrincipalType,
    Profile, ProfileId, ProfileMetadata, ProfileStatus, ProvisioningConnectorId, Session,
    SourceWrite,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::{
    CoordinodeBackend, Decision, Params, Row, Statements, finalize, get_id, get_int, get_opt_text,
    get_opt_time, get_parsed, get_text, get_texts, get_time, key, opt_text, opt_time, texts, time,
    uuid,
};

const METADATA: &str = "m.profile_id AS profile_id, m.meta_key AS meta_key, m.value AS value,
    m.created_at AS created_at, m.updated_at AS updated_at";

const PAT: &str = "t.id AS id, t.profile_id AS profile_id, t.name AS name,
    t.description AS description, t.token_hash AS token_hash, t.token_prefix AS token_prefix,
    t.scopes AS scopes, t.ip_allowlist AS ip_allowlist, t.status AS status,
    t.expires_at AS expires_at, t.last_used_at AS last_used_at,
    t.last_used_ip AS last_used_ip, t.use_count AS use_count, t.revoked_at AS revoked_at,
    t.revoked_by AS revoked_by, t.created_at AS created_at";

fn bin(bytes: &[u8; 16]) -> Value {
    Value::Binary(bytes.to_vec())
}

// === Profile metadata ===

fn metadata(row: &Row) -> SidResult<ProfileMetadata> {
    Ok(ProfileMetadata {
        profile_id: get_id(row, "profile_id")?,
        key: get_text(row, "meta_key")?,
        value: super::get_document(row, "value")?,
        created_at: get_time(row, "created_at")?,
        updated_at: get_time(row, "updated_at")?,
    })
}

fn metadata_pair(profile: ProfileId, meta_key: &str) -> SidResult<Value> {
    key(&[profile.as_bytes(), meta_key.as_bytes()])
}

fn metadata_of(tx: &Statements<'_>, profile: ProfileId) -> SidResult<Vec<ProfileMetadata>> {
    let rows = tx.run(
        &format!("MATCH (m:SidProfileMetadata) WHERE m.profile_id = $id RETURN {METADATA}"),
        Params::default().with("id", bin(profile.as_bytes())),
    )?;
    rows.iter().map(metadata).collect()
}

/// Set one metadata key of a profile in `tx`, claiming the profile, which is
/// deleted with its metadata.
fn set_metadata(tx: &Statements<'_>, m: &ProfileMetadata) -> SidResult<()> {
    super::profile::claim_profile(tx, m.profile_id)?;
    let document = super::document(&m.value, "metadata value")?;
    let pair = metadata_pair(m.profile_id, &m.key)?;
    let updated = tx.run(
        "MATCH (m:SidProfileMetadata) WHERE m.pair = $pair
         SET m.value = $value, m.updated_at = $updated_at RETURN m.pair AS pair",
        Params::default()
            .with("pair", pair.clone())
            .with("value", document.clone())
            .with("updated_at", time(m.updated_at)),
    )?;
    if updated.is_empty() {
        tx.run(
            "CREATE (m:SidProfileMetadata {pair: $pair, profile_id: $profile, meta_key: $key,
                value: $value, created_at: $created_at, updated_at: $updated_at})",
            Params::default()
                .with("pair", pair)
                .with("profile", bin(m.profile_id.as_bytes()))
                .with("key", Value::String(m.key.clone()))
                .with("value", document)
                .with("created_at", time(m.created_at))
                .with("updated_at", time(m.updated_at)),
        )?;
    }
    Ok(())
}

fn delete_metadata(tx: &Statements<'_>, profile: ProfileId, meta_key: &str) -> SidResult<()> {
    tx.run(
        "MATCH (m:SidProfileMetadata) WHERE m.pair = $pair DETACH DELETE m",
        Params::default().with("pair", metadata_pair(profile, meta_key)?),
    )?;
    Ok(())
}

// === Personal access tokens ===

fn pat(row: &Row) -> SidResult<PersonalAccessToken> {
    let use_count = get_int(row, "use_count")?;
    Ok(PersonalAccessToken {
        id: get_id(row, "id")?,
        profile_id: get_id(row, "profile_id")?,
        name: get_text(row, "name")?,
        description: get_opt_text(row, "description")?,
        token_hash: get_text(row, "token_hash")?,
        token_prefix: get_text(row, "token_prefix")?,
        scopes: get_texts(row, "scopes")?,
        ip_allowlist: get_texts(row, "ip_allowlist")?,
        status: get_parsed::<PatStatus>(row, "status")?,
        expires_at: get_opt_time(row, "expires_at")?,
        last_used_at: get_opt_time(row, "last_used_at")?,
        last_used_ip: get_opt_text(row, "last_used_ip")?,
        use_count: u64::try_from(use_count)
            .map_err(|_| SidError::Storage(format!("use_count: {use_count}")))?,
        revoked_at: get_opt_time(row, "revoked_at")?,
        revoked_by: get_opt_text(row, "revoked_by")?,
        created_at: get_time(row, "created_at")?,
    })
}

fn pats_where(
    tx: &Statements<'_>,
    filter: &str,
    value: Value,
) -> SidResult<Vec<PersonalAccessToken>> {
    let rows = tx.run(
        &format!("MATCH (t:SidPat) WHERE {filter} RETURN {PAT}"),
        Params::default().with("value", value),
    )?;
    rows.iter().map(pat).collect()
}

/// Revoke `ids` by `revoked_by` in `tx`.
fn revoke(tx: &Statements<'_>, ids: &[PatId], revoked_by: Option<&str>) -> SidResult<()> {
    let now = time(Timestamp::now());
    for id in ids {
        tx.run(
            "MATCH (t:SidPat) WHERE t.id = $id
             SET t.status = 'revoked', t.revoked_at = $now, t.revoked_by = $by",
            Params::default()
                .with("id", uuid(id.as_uuid()))
                .with("now", now.clone())
                .with("by", opt_text(revoked_by)),
        )?;
    }
    Ok(())
}

/// Revoke every active token of `profile` in `tx`; how many.
pub(super) fn revoke_active(
    tx: &Statements<'_>,
    profile: ProfileId,
    revoked_by: &str,
) -> SidResult<u64> {
    let active: Vec<PatId> = pats_where(tx, "t.profile_id = $value", bin(profile.as_bytes()))?
        .into_iter()
        .filter(|t| t.status == PatStatus::Active)
        .map(|t| t.id)
        .collect();
    revoke(tx, &active, Some(revoked_by))?;
    u64::try_from(active.len()).map_err(|_| SidError::Storage("revoked count".into()))
}

// === Directory user resources ===

const RESOURCE: &str = "d.id AS id, d.profile_id AS profile_id, d.revision AS revision,
    d.deleted_at AS deleted_at, d.active AS active";

fn resource(row: &Row) -> SidResult<DirectoryResource> {
    let revision = get_int(row, "revision")?;
    Ok(DirectoryResource {
        id: DirectoryUserId(super::get_uuid(row, "id")?),
        profile_id: get_id(row, "profile_id")?,
        revision: u64::try_from(revision)
            .map_err(|_| SidError::Storage(format!("directory resource revision: {revision}")))?,
        deleted_at: get_opt_time(row, "deleted_at")?,
        active: super::get_bool(row, "active")?,
    })
}

fn resources_where(
    tx: &Statements<'_>,
    filter: &str,
    value: Value,
) -> SidResult<Vec<DirectoryResource>> {
    let rows = tx.run(
        &format!("MATCH (d:SidDirectoryUser) WHERE {filter} RETURN {RESOURCE}"),
        Params::default().with("value", value),
    )?;
    rows.iter().map(resource).collect()
}

/// The live resource of `profile` in `tx`, if it has one.
fn live_resource(tx: &Statements<'_>, profile: ProfileId) -> SidResult<Option<DirectoryResource>> {
    Ok(
        resources_where(tx, "d.profile_id = $value", bin(profile.as_bytes()))?
            .into_iter()
            .find(DirectoryResource::is_live),
    )
}

fn create_resource(tx: &Statements<'_>, r: &DirectoryResource) -> SidResult<()> {
    let revision = i64::try_from(r.revision)
        .map_err(|e| SidError::Validation(format!("directory resource revision: {e}")))?;
    tx.run(
        "CREATE (d:SidDirectoryUser {id: $id, profile_id: $profile, revision: $revision,
            deleted_at: $deleted_at, active: $active})",
        Params::default()
            .with("id", uuid(&r.id.0))
            .with("profile", bin(r.profile_id.as_bytes()))
            .with("revision", Value::Int(revision))
            .with("deleted_at", opt_time(r.deleted_at))
            .with("active", Value::Bool(r.active)),
    )?;
    Ok(())
}

/// Assign the new account `profile` its directory resource in `tx`.
pub(super) fn assign_resource(tx: &Statements<'_>, profile: &Profile) -> SidResult<()> {
    create_resource(
        tx,
        &DirectoryResource {
            id: DirectoryUserId::new(),
            profile_id: profile.id,
            revision: 0,
            deleted_at: None,
            active: true,
        },
    )
}

/// Require the live resource `id` of `profile` in `tx`, deleting it when
/// `delete` and setting the relationship's activity when `active` is given;
/// anything else (unknown, deleted, another account's) is `NotFound`. The
/// matched node is written either way, so a concurrent deletion conflicts
/// with this transaction.
fn hold_resource(
    tx: &Statements<'_>,
    id: DirectoryUserId,
    profile: ProfileId,
    delete: bool,
    active: Option<bool>,
) -> SidResult<()> {
    let held = resources_where(tx, "d.id = $value", uuid(&id.0))?
        .into_iter()
        .find(|r| r.profile_id == profile && r.is_live());
    let Some(held) = held else {
        return Err(SidError::NotFound(format!("directory user {id}")));
    };
    // A deletion and a change of the relationship's state are changes of
    // the resource: its revision moves.
    let stays = active.filter(|_| !delete).unwrap_or(held.active);
    let changed = delete || stays != held.active;
    let revision = if changed {
        held.revision
            .checked_add(1)
            .ok_or_else(|| SidError::Validation("directory resource revision exhausted".into()))?
    } else {
        held.revision
    };
    let deleted_at = delete.then(Timestamp::now);
    let revision = i64::try_from(revision)
        .map_err(|e| SidError::Validation(format!("directory resource revision: {e}")))?;
    tx.run(
        "MATCH (d:SidDirectoryUser) WHERE d.id = $id
         SET d.revision = $revision, d.deleted_at = $deleted_at, d.active = $active",
        Params::default()
            .with("id", uuid(&id.0))
            .with("revision", Value::Int(revision))
            .with("deleted_at", opt_time(deleted_at))
            .with("active", Value::Bool(stays)),
    )?;
    if delete {
        // Its sources keep their provenance and give their identifiers up.
        release_identifiers(tx, id)?;
        tx.run(
            "MATCH (s:SidDirectorySource) WHERE s.resource_id = $id SET s.retired = true",
            Params::default().with("id", uuid(&id.0)),
        )?;
    }
    if changed {
        // The memberships resting on this resource stand or fall with it.
        super::rbac::settle_resource_members(tx, id)?;
    }
    Ok(())
}

// === Source correlations ===

const SOURCE: &str = "s.resource_id AS resource_id, s.connector_id AS connector_id,
    s.external_id AS external_id, s.retired AS retired, s.created AS created,
    s.managed AS managed";

/// A stored set of rights; bits that are no right are a broken record.
pub(super) fn rights(bits: i64) -> SidResult<DirectoryRights> {
    i32::try_from(bits)
        .ok()
        .and_then(DirectoryRights::from_bits)
        .ok_or_else(|| SidError::Storage(format!("directory rights: unknown bits in {bits}")))
}

fn source(row: &Row) -> SidResult<DirectorySource> {
    Ok(DirectorySource {
        resource: DirectoryUserId(super::get_uuid(row, "resource_id")?),
        connector: get_id(row, "connector_id")?,
        external_id: get_opt_text(row, "external_id")?,
        retired: super::get_bool(row, "retired")?,
        created: super::get_bool(row, "created")?,
        managed: rights(super::get_int(row, "managed")?)?,
    })
}

/// Assign the live user `resource` to `connector` with `rights`, or withdraw
/// it when `rights` is empty. A connector that knows the user keeps its
/// identifier; one that does not becomes a source of it. False when a
/// withdrawal found no assignment and nothing was written.
pub(super) fn manage_user(
    tx: &Statements<'_>,
    connector: ProvisioningConnectorId,
    resource: DirectoryUserId,
    rights: DirectoryRights,
) -> SidResult<bool> {
    // The resource is written, so a concurrent deletion conflicts.
    let live = tx.run(
        "MATCH (d:SidDirectoryUser) WHERE d.id = $id AND d.deleted_at IS NULL
         SET d.turn = coalesce(d.turn, 0) + 1 RETURN d.id AS id",
        Params::default().with("id", uuid(&resource.0)),
    )?;
    if live.is_empty() {
        return Err(SidError::NotFound(format!("directory user {resource}")));
    }
    let pair = source_pair(resource, connector)?;
    let held = sources_where(tx, "s.pair = $value", pair.clone())?
        .into_iter()
        .find(|s| !s.retired);
    match held {
        None if rights.is_empty() => Ok(false),
        Some(held) if rights.is_empty() && held.managed.is_empty() => Ok(false),
        Some(_) => {
            tx.run(
                "MATCH (s:SidDirectorySource) WHERE s.pair = $pair SET s.managed = $managed",
                Params::default()
                    .with("pair", pair)
                    .with("managed", Value::Int(i64::from(rights.bits()))),
            )?;
            Ok(true)
        }
        None => {
            create_source(
                tx,
                &DirectorySource {
                    resource,
                    connector,
                    external_id: None,
                    retired: false,
                    created: false,
                    managed: rights,
                },
            )?;
            Ok(true)
        }
    }
}

fn sources_where(
    tx: &Statements<'_>,
    filter: &str,
    value: Value,
) -> SidResult<Vec<DirectorySource>> {
    let rows = tx.run(
        &format!("MATCH (s:SidDirectorySource) WHERE {filter} RETURN {SOURCE}"),
        Params::default().with("value", value),
    )?;
    rows.iter().map(source).collect()
}

/// The correlations of `connector`, the live ones and the retired.
fn sources_of_connector(
    tx: &Statements<'_>,
    connector: ProvisioningConnectorId,
) -> SidResult<Vec<DirectorySource>> {
    sources_where(tx, "s.connector_id = $value", uuid(&connector.into_uuid()))
}

fn source_pair(resource: DirectoryUserId, connector: ProvisioningConnectorId) -> SidResult<Value> {
    key(&[resource.0.as_bytes(), connector.into_uuid().as_bytes()])
}

/// An identifier `connector` already gives another live resource is
/// `Conflict`.
fn check_identifier(
    tx: &Statements<'_>,
    connector: ProvisioningConnectorId,
    resource: DirectoryUserId,
    external_id: Option<&str>,
) -> SidResult<()> {
    let Some(external_id) = external_id else {
        return Ok(());
    };
    if external_id.is_empty() {
        return Err(SidError::Validation(
            "a source identifier is not empty".into(),
        ));
    }
    let taken = sources_of_connector(tx, connector)?.into_iter().any(|s| {
        !s.retired && s.resource != resource && s.external_id.as_deref() == Some(external_id)
    });
    if taken {
        return Err(SidError::Conflict(
            "the source already names another resource by this identifier".into(),
        ));
    }
    Ok(())
}

/// Hold `external_id` as the identifier `connector` gives one live resource:
/// a node of its own, unique by connector and identifier. A check of the
/// correlations only reads, so of concurrent writers naming two resources
/// by one identifier it is this node that lets one commit and refuses the
/// rest.
fn reserve_identifier(
    tx: &Statements<'_>,
    connector: ProvisioningConnectorId,
    external_id: Option<&str>,
) -> SidResult<()> {
    let Some(external_id) = external_id else {
        return Ok(());
    };
    tx.run(
        "CREATE (i:SidDirectoryIdentifier {key: $key})",
        Params::default().with(
            "key",
            key(&[connector.into_uuid().as_bytes(), external_id.as_bytes()])?,
        ),
    )?;
    Ok(())
}

/// Give `external_id` of `connector` up, for another resource to take.
fn release_identifier(
    tx: &Statements<'_>,
    connector: ProvisioningConnectorId,
    external_id: Option<&str>,
) -> SidResult<()> {
    let Some(external_id) = external_id else {
        return Ok(());
    };
    tx.run(
        "MATCH (i:SidDirectoryIdentifier) WHERE i.key = $key DETACH DELETE i",
        Params::default().with(
            "key",
            key(&[connector.into_uuid().as_bytes(), external_id.as_bytes()])?,
        ),
    )?;
    Ok(())
}

/// Give up the identifiers the live correlations of `resource` hold.
fn release_identifiers(tx: &Statements<'_>, resource: DirectoryUserId) -> SidResult<()> {
    for held in sources_where(tx, "s.resource_id = $value", uuid(&resource.0))? {
        if !held.retired {
            release_identifier(tx, held.connector, held.external_id.as_deref())?;
        }
    }
    Ok(())
}

fn create_source(tx: &Statements<'_>, s: &DirectorySource) -> SidResult<()> {
    if !s.retired {
        reserve_identifier(tx, s.connector, s.external_id.as_deref())?;
    }
    tx.run(
        "CREATE (s:SidDirectorySource {pair: $pair, resource_id: $resource,
            connector_id: $connector, external_id: $external_id, retired: $retired,
            created: $created, managed: $managed})",
        Params::default()
            .with("pair", source_pair(s.resource, s.connector)?)
            .with("resource", uuid(&s.resource.0))
            .with("connector", uuid(&s.connector.into_uuid()))
            .with("external_id", opt_text(s.external_id.as_deref()))
            .with("retired", Value::Bool(s.retired))
            .with("created", Value::Bool(s.created))
            .with("managed", Value::Int(i64::from(s.managed.bits()))),
    )?;
    Ok(())
}

/// Record what the write's source knows of the resource `profile` has just
/// been given.
fn record_source(tx: &Statements<'_>, profile: ProfileId, write: &SourceWrite) -> SidResult<()> {
    let resource = live_resource(tx, profile)?
        .ok_or_else(|| SidError::Storage(format!("profile {profile} has no resource")))?
        .id;
    check_identifier(tx, write.connector, resource, write.external_id.as_deref())?;
    create_source(
        tx,
        &DirectorySource {
            resource,
            connector: write.connector,
            external_id: write.external_id.clone(),
            retired: false,
            // The creator is recorded as such and assigned nothing by
            // creating.
            created: true,
            managed: DirectoryRights::NONE,
        },
    )
}

/// Give the correlation the write's source already has with `resource` the
/// identifier the write carries. A source without one is not given one: no
/// source takes a resource over by writing to it.
fn update_source(
    tx: &Statements<'_>,
    resource: DirectoryUserId,
    write: &SourceWrite,
) -> SidResult<()> {
    let pair = source_pair(resource, write.connector)?;
    let held = sources_where(tx, "s.pair = $value", pair.clone())?;
    let Some(held) = held.iter().find(|s| !s.retired) else {
        return Ok(());
    };
    check_identifier(tx, write.connector, resource, write.external_id.as_deref())?;
    if held.external_id != write.external_id {
        release_identifier(tx, write.connector, held.external_id.as_deref())?;
        reserve_identifier(tx, write.connector, write.external_id.as_deref())?;
    }
    tx.run(
        "MATCH (s:SidDirectorySource) WHERE s.pair = $pair SET s.external_id = $external_id",
        Params::default()
            .with("pair", pair)
            .with("external_id", opt_text(write.external_id.as_deref())),
    )?;
    Ok(())
}

/// Delete in `tx` the metadata, tokens and directory resources of `profile`,
/// with the correlations of those resources.
pub(super) fn delete_profile_records(tx: &Statements<'_>, profile: ProfileId) -> SidResult<()> {
    for resource in resources_where(tx, "d.profile_id = $value", bin(profile.as_bytes()))? {
        release_identifiers(tx, resource.id)?;
        tx.run(
            "MATCH (s:SidDirectorySource) WHERE s.resource_id = $id DETACH DELETE s",
            Params::default().with("id", uuid(&resource.id.0)),
        )?;
    }
    for query in [
        "MATCH (d:SidDirectoryUser) WHERE d.profile_id = $id DETACH DELETE d",
        "MATCH (m:SidProfileMetadata) WHERE m.profile_id = $id DETACH DELETE m",
        "MATCH (t:SidPat) WHERE t.profile_id = $id DETACH DELETE t",
    ] {
        tx.run(query, Params::default().with("id", bin(profile.as_bytes())))?;
    }
    Ok(())
}

// === Directory query ===

/// Simple lower case of each code point, as the SQL backends fold
/// (`caseExact: false`, RFC 7643 §2.2).
fn fold(text: &str) -> String {
    text.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// What one user of the directory is filtered on.
struct Candidate {
    profile: Profile,
    usernames: Vec<String>,
    emails: Vec<String>,
    phones: Vec<String>,
    metadata: Vec<ProfileMetadata>,
    /// The asking source's own identifier of the user's resource, if any:
    /// another source's is never compared.
    external_id: Option<String>,
    /// SCIM `active` of the user (`DirectoryResource::shows_active`).
    active: bool,
}

impl Candidate {
    /// The non-empty string value of metadata `key`.
    fn metadata(&self, meta_key: &str) -> Option<String> {
        self.metadata
            .iter()
            .find(|m| m.key == meta_key)
            .and_then(|m| m.value.as_str())
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    }

    fn display(&self) -> Option<String> {
        let p = &self.profile;
        let parts: Vec<&str> = [
            &p.honorific_prefix,
            &p.given_name,
            &p.middle_name,
            &p.family_name,
            &p.honorific_suffix,
        ]
        .into_iter()
        .filter_map(|part| part.as_deref().filter(|s| !s.is_empty()))
        .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }

    fn single(&self, attr: Attr) -> Option<String> {
        let non_empty = |v: &Option<String>| v.clone().filter(|s| !s.is_empty());
        match attr {
            Attr::GivenName => non_empty(&self.profile.given_name),
            Attr::FamilyName => non_empty(&self.profile.family_name),
            Attr::DisplayName => self.display(),
            Attr::FormattedName => {
                let named = non_empty(&self.profile.given_name).is_some()
                    || non_empty(&self.profile.family_name).is_some();
                if named { self.display() } else { None }
            }
            Attr::ExternalId => self.external_id.clone(),
            Attr::Title => self.metadata(metadata_keys::TITLE),
            Attr::Department => self.metadata(metadata_keys::DEPARTMENT),
            Attr::Active | Attr::UserName | Attr::Email | Attr::Phone => None,
        }
    }

    fn values(&self, attr: Attr) -> &[String] {
        match attr {
            Attr::UserName => &self.usernames,
            Attr::Email => &self.emails,
            Attr::Phone => &self.phones,
            _ => &[],
        }
    }

    fn matches(&self, filter: &DirectoryFilter) -> SidResult<bool> {
        Ok(match filter {
            DirectoryFilter::And(a, b) => self.matches(a)? && self.matches(b)?,
            DirectoryFilter::Or(a, b) => self.matches(a)? || self.matches(b)?,
            DirectoryFilter::Not(inner) => !self.matches(inner)?,
            DirectoryFilter::Present(attr) => match attr {
                Attr::Active => true,
                Attr::UserName | Attr::Email | Attr::Phone => {
                    self.values(*attr).iter().any(|v| !v.is_empty())
                }
                _ => self.single(*attr).is_some(),
            },
            DirectoryFilter::Compare {
                attribute,
                operator,
                value,
            } => self.compare(*attribute, *operator, value)?,
        })
    }

    fn compare(&self, attr: Attr, op: Op, value: &str) -> SidResult<bool> {
        match attr {
            Attr::Active => {
                // RFC 7644 §3.4.2.2: a boolean compares only by eq/ne.
                let wanted = match value.to_ascii_lowercase().as_str() {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(SidError::Validation(
                            "active compares with true or false".into(),
                        ));
                    }
                };
                let wanted = match op {
                    Op::Eq => wanted,
                    Op::Ne => !wanted,
                    _ => {
                        return Err(SidError::Validation(
                            "active compares by eq or ne only".into(),
                        ));
                    }
                };
                Ok(self.active == wanted)
            }
            Attr::UserName | Attr::Email | Attr::Phone => Ok(self
                .values(attr)
                .iter()
                .filter(|v| !v.is_empty())
                .any(|v| compare(v, op, value, attr.case_exact()))),
            // A missing value matches no comparison.
            _ => Ok(self
                .single(attr)
                .is_some_and(|v| compare(&v, op, value, attr.case_exact()))),
        }
    }
}

/// `stored op wanted`, case folded unless the attribute is case-exact;
/// ordering compares code points.
fn compare(stored: &str, op: Op, wanted: &str, case_exact: bool) -> bool {
    let (a, b) = if case_exact {
        (stored.to_owned(), wanted.to_owned())
    } else {
        (fold(stored), fold(wanted))
    };
    match op {
        Op::Eq => a == b,
        Op::Ne => a != b,
        Op::Contains => a.contains(&b),
        Op::StartsWith => a.starts_with(&b),
        Op::EndsWith => a.ends_with(&b),
        Op::Greater => a > b,
        Op::GreaterOrEqual => a >= b,
        Op::Less => a < b,
        Op::LessOrEqual => a <= b,
    }
}

/// The directory's users matching `query`, oldest first, then by id.
fn query_directory(tx: &Statements<'_>, query: &DirectoryQuery) -> SidResult<DirectoryPage> {
    // A corporate login is `{userName}#{domain}`: only logins of this domain
    // carry a userName, the suffix stripped.
    let suffix = format!("#{}", query.org_domain);
    let mut matching = Vec::new();
    let mut resources = Vec::new();
    // The asking source's live correlations, read once for the whole scan.
    let sources: Vec<DirectorySource> = match query.source {
        Some(connector) => sources_of_connector(tx, connector)?
            .into_iter()
            .filter(|s| !s.retired)
            .collect(),
        None => Vec::new(),
    };
    for profile in super::profile::profiles(tx, "", Params::default())? {
        // Retired profiles (closed, purged) are never part of the directory.
        if matches!(
            profile.status,
            ProfileStatus::Closed | ProfileStatus::Purged
        ) {
            continue;
        }
        // A user is served while its directory resource is live: a deleted
        // resource is in no query (RFC 7644 3.6).
        let Some(live) = live_resource(tx, profile.id)? else {
            continue;
        };
        resources.push(live);
        let principals = super::principal::held_by(tx, profile.id)?;
        let candidate = Candidate {
            active: live.shows_active(&profile),
            external_id: sources
                .iter()
                .find(|s| s.resource == live.id)
                .and_then(|s| s.external_id.clone()),
            usernames: principals
                .iter()
                .filter(|p| p.principal_type == PrincipalType::Username)
                .filter_map(|p| {
                    p.value
                        .strip_suffix(&suffix)
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned)
                })
                .collect(),
            // The numbers served: the contacts (`ProfilePhone::served`).
            phones: super::profile::phones_of(tx, profile.id)?
                .iter()
                .map(|contact| contact.served(&principals))
                .collect(),
            emails: super::profile::emails_of(tx, profile.id)?
                .into_iter()
                .map(|e| e.email)
                .collect(),
            metadata: metadata_of(tx, profile.id)?,
            profile,
        };
        let selected = match &query.filter {
            Some(filter) => candidate.matches(filter)?,
            None => true,
        };
        if selected {
            matching.push(candidate.profile);
        }
    }
    let total = u64::try_from(matching.len()).map_err(|_| SidError::Storage("total".into()))?;
    let offset = usize::try_from(query.offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(query.limit).unwrap_or(usize::MAX);
    let profiles: Vec<Profile> = matching.into_iter().skip(offset).take(limit).collect();
    let (mut principals, mut emails, mut metadata) = (Vec::new(), Vec::new(), Vec::new());
    let mut phones = Vec::new();
    for profile in &profiles {
        principals.extend(super::principal::held_by(tx, profile.id)?);
        emails.extend(super::profile::emails_of(tx, profile.id)?);
        phones.extend(super::profile::phones_of(tx, profile.id)?);
        metadata.extend(metadata_of(tx, profile.id)?);
    }
    Ok(DirectoryPage {
        total,
        users: crate::directory_query::assemble(
            profiles, resources, sources, principals, emails, phones, metadata,
        )?,
    })
}

// === Directory writes ===

fn write_user(
    tx: &Statements<'_>,
    write: &DirectoryUserWrite,
    ctx: &mut MutationContext,
) -> SidResult<Vec<Session>> {
    let profile_id = write.profile_id();
    if write.delete_resource && write.resource.is_none() {
        return Err(SidError::Validation(
            "a directory deletion names its resource".into(),
        ));
    }
    match write.mode {
        DirectoryWriteMode::Create => {
            if write.resource.is_some() {
                return Err(SidError::Validation(
                    "a directory create is given no resource".into(),
                ));
            }
            super::profile::insert(tx, &write.profile)?;
            if let Some(source) = &write.source {
                record_source(tx, profile_id, source)?;
            }
        }
        DirectoryWriteMode::Update => {
            // The resource first: a deletion that committed since the caller
            // read it refuses the write as not found.
            if let Some(resource) = write.resource {
                hold_resource(
                    tx,
                    resource,
                    profile_id,
                    write.delete_resource,
                    write.resource_active,
                )?;
                if let Some(source) = write.source.as_ref().filter(|_| !write.delete_resource) {
                    update_source(tx, resource, source)?;
                }
            }
            // A missing account or one changed since it was read refuses
            // the whole write.
            if !super::profile::update(tx, &write.profile)? {
                return Err(match super::profile::get(tx, profile_id)? {
                    None => SidError::NotFound(format!("profile {profile_id}")),
                    Some(_) => SidError::InvalidState(format!(
                        "profile {profile_id} changed since it was read"
                    )),
                });
            }
        }
    }
    for id in &write.unbind {
        super::principal::unbind(tx, *id, profile_id)?;
    }
    // Contacts before bindings: an email binding names the contact that
    // holds its mailbox.
    for id in &write.remove_emails {
        super::profile::delete_email(tx, *id, Some(profile_id))?;
    }
    for email in &write.add_emails {
        super::profile::upsert_email(tx, email)?;
    }
    for p in &write.bind {
        if p.profile_id != profile_id {
            return Err(SidError::Validation(
                "a directory write binds principals to its own account only".into(),
            ));
        }
        super::principal::bind(tx, p)?;
    }
    for id in &write.remove_phones {
        super::profile::delete_phone(tx, *id, Some(profile_id))?;
    }
    for phone in &write.add_phones {
        super::profile::upsert_phone(tx, phone)?;
    }
    for meta_key in &write.remove_metadata {
        delete_metadata(tx, profile_id, meta_key)?;
    }
    for m in &write.set_metadata {
        if m.profile_id != profile_id {
            return Err(SidError::Validation(
                "a directory write sets its own account's metadata only".into(),
            ));
        }
        set_metadata(tx, m)?;
    }
    Ok(match &write.end_access {
        Some(end) => {
            let ended = super::session::end_profile_sessions(tx, profile_id, end, ctx)?;
            revoke_active(tx, profile_id, &end.by)?;
            ended
        }
        None => Vec::new(),
    })
}

fn write_group(tx: &Statements<'_>, write: &DirectoryGroupWrite) -> SidResult<()> {
    let group_id = write.group.id;
    match write.mode {
        DirectoryWriteMode::Create => super::rbac::insert_group(tx, &write.group)?,
        DirectoryWriteMode::Update => {
            if !super::rbac::update_group(tx, &write.group)? {
                return Err(SidError::NotFound(format!("group {group_id}")));
            }
        }
    }
    // A replacement reads the origin's assignments inside its write, under
    // the group's turn.
    let held = if write.replaces_members {
        super::rbac::origin_members(tx, group_id, write.source)?
    } else {
        Vec::new()
    };
    for profile in write.withdrawn(&held) {
        super::rbac::remove_member(tx, group_id, profile, write.source)?;
    }
    for member in &write.add_members {
        if member.group_id != group_id {
            return Err(SidError::Validation(
                "a group write adds members to its own group only".into(),
            ));
        }
        super::rbac::add_member(tx, member, write.source)?;
    }
    Ok(())
}

impl CoordinodeBackend {
    // === Directory ===

    pub(super) async fn write_directory_user(
        &self,
        write: &DirectoryUserWrite,
        ctx: MutationContext,
    ) -> SidResult<Vec<Session>> {
        let write = write.clone();
        self.transaction(move |tx| {
            let mut ctx = ctx.clone();
            let ended = write_user(tx, &write, &mut ctx)?;
            finalize(tx, &format!("profile:{}", write.profile_id()), ctx)?;
            Ok(Decision::Commit(ended))
        })
        .await
    }

    pub(super) async fn write_directory_group(
        &self,
        write: &DirectoryGroupWrite,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let write = write.clone();
        self.mutate(format!("group:{}", write.group.id), ctx, move |tx| {
            write_group(tx, &write)
        })
        .await
    }

    pub(super) async fn find_directory_user(
        &self,
        id: DirectoryUserId,
    ) -> SidResult<Option<DirectoryResource>> {
        self.read(move |tx| Ok(resources_where(tx, "d.id = $value", uuid(&id.0))?.pop()))
            .await
    }

    pub(super) async fn directory_users_of(
        &self,
        profiles: &[ProfileId],
    ) -> SidResult<Vec<DirectoryResource>> {
        let profiles = profiles.to_vec();
        self.read(move |tx| {
            let mut found = Vec::new();
            for profile in &profiles {
                found.extend(live_resource(tx, *profile)?);
            }
            Ok(found)
        })
        .await
    }

    pub(super) async fn export_directory_users(&self) -> SidResult<Vec<DirectoryResource>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (d:SidDirectoryUser) RETURN {RESOURCE}"),
                Params::default(),
            )?;
            let mut all = rows.iter().map(resource).collect::<SidResult<Vec<_>>>()?;
            all.sort_by_key(|r| (r.profile_id, r.id));
            Ok(all)
        })
        .await
    }

    pub(super) async fn import_directory_users(
        &self,
        profile_id: ProfileId,
        resources: &[DirectoryResource],
        sources: &[DirectorySource],
        ctx: MutationContext,
    ) -> SidResult<()> {
        if resources.iter().any(|r| r.profile_id != profile_id)
            || resources.iter().filter(|r| r.is_live()).count() > 1
        {
            return Err(SidError::Validation(
                "an account's directory resources are its own, one of them live at most".into(),
            ));
        }
        if sources
            .iter()
            .any(|s| !resources.iter().any(|r| r.id == s.resource))
        {
            return Err(SidError::Validation(
                "a directory source names a resource of the account".into(),
            ));
        }
        let resources = resources.to_vec();
        let sources = sources.to_vec();
        self.mutate(format!("profile:{profile_id}"), ctx, move |tx| {
            // The resource assigned when the account was restored gives way
            // to the ones the account had.
            if super::profile::get(tx, profile_id)?.is_none() {
                return Err(SidError::NotFound(format!("profile {profile_id}")));
            }
            for r in &resources {
                if resources_where(tx, "d.id = $value", uuid(&r.id.0))?
                    .iter()
                    .any(|held| held.profile_id != profile_id)
                {
                    return Err(SidError::Conflict(format!(
                        "directory user {} stands for another account",
                        r.id
                    )));
                }
            }
            // The sources of the resources it has and of the ones it takes
            // are replaced by exactly the ones given.
            let held = resources_where(tx, "d.profile_id = $value", bin(profile_id.as_bytes()))?;
            for id in held
                .iter()
                .map(|r| r.id)
                .chain(resources.iter().map(|r| r.id))
            {
                release_identifiers(tx, id)?;
                tx.run(
                    "MATCH (s:SidDirectorySource) WHERE s.resource_id = $id DETACH DELETE s",
                    Params::default().with("id", uuid(&id.0)),
                )?;
            }
            tx.run(
                "MATCH (d:SidDirectoryUser) WHERE d.profile_id = $id DETACH DELETE d",
                Params::default().with("id", bin(profile_id.as_bytes())),
            )?;
            for r in &resources {
                create_resource(tx, r)?;
            }
            for s in &sources {
                if !s.retired {
                    check_identifier(tx, s.connector, s.resource, s.external_id.as_deref())?;
                }
                create_source(tx, s)?;
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn directory_sources(
        &self,
        connector: Option<ProvisioningConnectorId>,
        resources: &[DirectoryUserId],
    ) -> SidResult<Vec<DirectorySource>> {
        let resources = resources.to_vec();
        self.read(move |tx| {
            let mut found = Vec::new();
            for resource in &resources {
                found.extend(
                    sources_where(tx, "s.resource_id = $value", uuid(&resource.0))?
                        .into_iter()
                        .filter(|s| !s.retired && connector.is_none_or(|c| c == s.connector)),
                );
            }
            found.sort_by_key(|s| (s.resource, s.connector.into_uuid()));
            Ok(found)
        })
        .await
    }

    pub(super) async fn find_directory_source(
        &self,
        connector: ProvisioningConnectorId,
        external_id: &str,
    ) -> SidResult<Option<DirectorySource>> {
        let external_id = external_id.to_owned();
        self.read(move |tx| {
            Ok(sources_of_connector(tx, connector)?
                .into_iter()
                .find(|s| !s.retired && s.external_id.as_deref() == Some(external_id.as_str())))
        })
        .await
    }

    pub(super) async fn export_directory_sources(&self) -> SidResult<Vec<DirectorySource>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (s:SidDirectorySource) RETURN {SOURCE}"),
                Params::default(),
            )?;
            let mut all = rows.iter().map(source).collect::<SidResult<Vec<_>>>()?;
            all.sort_by_key(|s| (s.resource, s.connector.into_uuid()));
            Ok(all)
        })
        .await
    }

    pub(super) async fn query_directory(&self, query: &DirectoryQuery) -> SidResult<DirectoryPage> {
        let query = query.clone();
        // The total and the page read one snapshot.
        self.read(move |tx| query_directory(tx, &query)).await
    }

    // === Profile metadata ===

    pub(super) async fn get_profile_metadata(
        &self,
        profile: ProfileId,
        meta_key: &str,
    ) -> SidResult<Option<ProfileMetadata>> {
        let meta_key = meta_key.to_owned();
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (m:SidProfileMetadata) WHERE m.pair = $pair RETURN {METADATA}"),
                Params::default().with("pair", metadata_pair(profile, &meta_key)?),
            )?;
            rows.first().map(metadata).transpose()
        })
        .await
    }

    pub(super) async fn set_profile_metadata(
        &self,
        m: &ProfileMetadata,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let m = m.clone();
        self.mutate(format!("profile:{}", m.profile_id), ctx, move |tx| {
            set_metadata(tx, &m)
        })
        .await
    }

    pub(super) async fn delete_profile_metadata(
        &self,
        profile: ProfileId,
        meta_key: &str,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let meta_key = meta_key.to_owned();
        self.mutate(format!("profile:{profile}"), ctx, move |tx| {
            delete_metadata(tx, profile, &meta_key)
        })
        .await
    }

    pub(super) async fn list_profile_metadata(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<ProfileMetadata>> {
        self.read(move |tx| metadata_of(tx, profile)).await
    }

    // === Personal access tokens ===

    pub(super) async fn get_pat(&self, id: PatId) -> SidResult<Option<PersonalAccessToken>> {
        self.read(move |tx| Ok(pats_where(tx, "t.id = $value", uuid(id.as_uuid()))?.pop()))
            .await
    }

    pub(super) async fn get_pat_by_token_hash(
        &self,
        token_hash: &str,
    ) -> SidResult<Option<PersonalAccessToken>> {
        let token_hash = token_hash.to_owned();
        self.read(move |tx| {
            Ok(pats_where(
                tx,
                "t.token_hash = $value",
                Value::String(token_hash.clone()),
            )?
            .pop())
        })
        .await
    }

    pub(super) async fn create_pat(
        &self,
        t: &PersonalAccessToken,
        active_limit: Option<u64>,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let t = t.clone();
        self.mutate(format!("pat:{}", t.id), ctx, move |tx| {
            // The owner's turn makes the count and the insert one step.
            let owner = tx.run(
                "MATCH (p:SidProfile) WHERE p.id = $id
                 SET p.pat_turn = coalesce(p.pat_turn, 0) + 1 RETURN p.id AS id",
                Params::default().with("id", bin(t.profile_id.as_bytes())),
            )?;
            if owner.is_empty() {
                return Err(SidError::NotFound(format!("profile {}", t.profile_id)));
            }
            let held = pats_where(tx, "t.profile_id = $value", bin(t.profile_id.as_bytes()))?;
            if held.iter().any(|h| h.id == t.id) {
                return Err(SidError::Conflict("PAT already exists".into()));
            }
            if let Some(limit) = active_limit {
                let active = held
                    .iter()
                    .filter(|h| h.status == PatStatus::Active)
                    .count();
                if u64::try_from(active).is_ok_and(|n| n >= limit) {
                    return Err(SidError::ResourceExhausted(format!(
                        "profile already holds {limit} active PATs"
                    )));
                }
            }
            tx.run(
                "CREATE (t:SidPat {id: $id, profile_id: $profile_id, name: $name,
                    description: $description, token_hash: $token_hash,
                    token_prefix: $token_prefix, scopes: $scopes, ip_allowlist: $ip_allowlist,
                    status: $status, expires_at: $expires_at, last_used_at: $last_used_at,
                    last_used_ip: $last_used_ip, use_count: $use_count, revoked_at: $revoked_at,
                    revoked_by: $revoked_by, created_at: $created_at})",
                Params::default()
                    .with("id", uuid(t.id.as_uuid()))
                    .with("profile_id", bin(t.profile_id.as_bytes()))
                    .with("name", Value::String(t.name.clone()))
                    .with("description", opt_text(t.description.as_deref()))
                    .with("token_hash", Value::String(t.token_hash.clone()))
                    .with("token_prefix", Value::String(t.token_prefix.clone()))
                    .with("scopes", texts(&t.scopes))
                    .with("ip_allowlist", texts(&t.ip_allowlist))
                    .with("status", Value::String(t.status.as_str().into()))
                    .with("expires_at", opt_time(t.expires_at))
                    .with("last_used_at", opt_time(t.last_used_at))
                    .with("last_used_ip", opt_text(t.last_used_ip.as_deref()))
                    .with(
                        "use_count",
                        Value::Int(
                            i64::try_from(t.use_count)
                                .map_err(|_| SidError::Validation("use count".into()))?,
                        ),
                    )
                    .with("revoked_at", opt_time(t.revoked_at))
                    .with("revoked_by", opt_text(t.revoked_by.as_deref()))
                    .with("created_at", time(t.created_at)),
            )?;
            Ok(())
        })
        .await
    }

    pub(super) async fn record_pat_use(
        &self,
        id: PatId,
        ip: Option<&str>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let ip = ip.map(str::to_owned);
        self.transaction(move |tx| {
            let now = Timestamp::now();
            let usable = pats_where(tx, "t.id = $value", uuid(id.as_uuid()))?
                .pop()
                .is_some_and(|t| {
                    t.status == PatStatus::Active && t.expires_at.is_none_or(|end| end > now)
                });
            if !usable {
                return Ok(Decision::Abandon(false));
            }
            tx.run(
                "MATCH (t:SidPat) WHERE t.id = $id AND t.status = 'active'
                 SET t.last_used_at = $now, t.last_used_ip = $ip, t.use_count = t.use_count + 1",
                Params::default()
                    .with("id", uuid(id.as_uuid()))
                    .with("now", time(now))
                    .with("ip", opt_text(ip.as_deref())),
            )?;
            finalize(tx, &format!("pat:{id}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn revoke_pat(
        &self,
        id: PatId,
        revoked_by: &str,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let revoked_by = revoked_by.to_owned();
        self.transaction(move |tx| {
            let open = pats_where(tx, "t.id = $value", uuid(id.as_uuid()))?
                .pop()
                .is_some_and(|t| t.status != PatStatus::Revoked);
            if !open {
                return Ok(Decision::Abandon(false));
            }
            revoke(tx, &[id], Some(&revoked_by))?;
            finalize(tx, &format!("pat:{id}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn list_pats_by_profile(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<PersonalAccessToken>> {
        self.read(move |tx| pats_where(tx, "t.profile_id = $value", bin(profile.as_bytes())))
            .await
    }

    pub(super) async fn list_all_pats(&self) -> SidResult<Vec<PersonalAccessToken>> {
        self.read(|tx| {
            let rows = tx.run(&format!("MATCH (t:SidPat) RETURN {PAT}"), Params::default())?;
            rows.iter().map(pat).collect()
        })
        .await
    }

    pub(super) async fn count_active_pats_by_profile(&self, profile: ProfileId) -> SidResult<u64> {
        let held = self.list_pats_by_profile(profile).await?;
        let active = held
            .iter()
            .filter(|t| t.status == PatStatus::Active)
            .count();
        u64::try_from(active).map_err(|_| SidError::Storage("active count".into()))
    }

    pub(super) async fn revoke_active_pats_by_profile(
        &self,
        profile: ProfileId,
        revoked_by: &str,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        let revoked_by = revoked_by.to_owned();
        self.transaction(move |tx| {
            let revoked = revoke_active(tx, profile, &revoked_by)?;
            if revoked == 0 && ctx.work.is_empty() && ctx.operation.is_none() {
                return Ok(Decision::Abandon(0));
            }
            finalize(
                tx,
                &format!("pat:cascade_revoke:profile:{profile}"),
                ctx.clone(),
            )?;
            Ok(Decision::Commit(revoked))
        })
        .await
    }

    pub(super) async fn revoke_unused_pats(
        &self,
        days: u32,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        let cutoff = Timestamp::now() - jiff::SignedDuration::from_hours(i64::from(days) * 24);
        self.transaction(move |tx| {
            // Unused since the cutoff: the last use, or the creation of one
            // never used, came before it.
            let unused: Vec<PatId> =
                pats_where(tx, "t.status = $value", Value::String("active".into()))?
                    .into_iter()
                    .filter(|t| t.last_used_at.unwrap_or(t.created_at) < cutoff)
                    .map(|t| t.id)
                    .collect();
            revoke(tx, &unused, None)?;
            let revoked =
                u64::try_from(unused.len()).map_err(|_| SidError::Storage("count".into()))?;
            if revoked == 0 && ctx.work.is_empty() && ctx.operation.is_none() {
                return Ok(Decision::Abandon(0));
            }
            finalize(tx, "pat:revoke_unused", ctx.clone())?;
            Ok(Decision::Commit(revoked))
        })
        .await
    }
}
