// SPDX-License-Identifier: AGPL-3.0-only
//! Roles, groups and their members, role assignments with their
//! administrative envelopes, Cedar policies and access requests, in
//! CoordiNode.
//!
//! Every assignment created or removed writes its role's node, and every
//! membership change or assignment to a group writes the group's node.
//! What a decision reads about those (the installation's last
//! administrator, the assignments under an approved ceiling a role edit
//! must admit, a grantor's absence from the group it grants) therefore
//! conflicts with a concurrent change of it. What a fence names that still
//! exists (its basis assignment, a membership) is held for the commit.

use std::collections::{BTreeSet, HashMap};

use coordinode_core::graph::types::Value;
use jiff::Timestamp;
use sid_core::models::{
    AccessRequest, AccessRequestId, AccessRequestStatus, AdminEnvelope, AdminOperation,
    AssignmentFence, AssignmentProvenance, AssignmentSet, AssignmentSetChange, AuthorityBasis,
    CedarPolicy, CedarPolicyId, Group, GroupId, GroupMember, INSTALLATION_SCOPE, MachineUserId,
    MutationContext, PolicyAuthority, PolicyOperation, PolicyScope, ProfileId, ProjectId,
    ProvisioningConnectorId, RecipientKind, ResourceId, Role, RoleAssignment, RoleAssignmentId,
    RoleAssignmentPrincipal, RoleEditFence, RoleId,
};
use sid_core::{Error as SidError, Result as SidResult};

use super::{
    CoordinodeBackend, Decision, Params, Row, Statements, claim_first, finalize, get_bool,
    get_bytes, get_int, get_opt_bytes, get_opt_int, get_opt_text, get_opt_time, get_parsed,
    get_text, get_texts, get_time, hold_first, key, opt_text, opt_time, texts, time,
};

const ROLE: &str = "r.id AS id, r.project_id AS project_id, r.role_key AS role_key,
    r.name AS name, r.description AS description, r.group_label AS group_label,
    r.permissions AS permissions, r.revision AS revision, r.created_at AS created_at,
    r.updated_at AS updated_at";

const GROUP: &str = "g.id AS id, g.project_id AS project_id, g.name AS name,
    g.description AS description, g.parent_group_id AS parent_group_id,
    g.created_at AS created_at, g.updated_at AS updated_at";

const MEMBER: &str = "m.group_id AS group_id, m.profile_id AS profile_id, m.added_at AS added_at";

const ASSIGNMENT: &str = "a.id AS id, a.profile_id AS profile_id, a.group_id AS group_id,
    a.machine_user_id AS machine_user_id, a.oauth_client_id AS oauth_client_id,
    a.connector_id AS connector_id, a.role_id AS role_id, a.scope AS scope,
    a.expires_at AS expires_at, a.created_at AS created_at, a.granted_by AS granted_by,
    a.basis_id AS basis_id, a.depends_on_id AS depends_on_id, a.ceiling AS ceiling,
    a.withheld_from AS withheld_from,
    a.policy_operations AS policy_operations, a.administers AS administers,
    a.admin_operations AS admin_operations, a.admin_ceiling AS admin_ceiling,
    a.admin_recipient_kinds AS admin_recipient_kinds, a.admin_group AS admin_group,
    a.admin_validity AS admin_validity, a.revision AS revision";

const POLICY: &str = "c.id AS id, c.project_id AS project_id, c.resource_id AS resource_id,
    c.name AS name, c.description AS description, c.policy_text AS policy_text,
    c.effect AS effect, c.enabled AS enabled, c.revision AS revision,
    c.created_at AS created_at, c.updated_at AS updated_at";

const REQUEST: &str = "q.id AS id, q.requester_id AS requester_id, q.project_id AS project_id,
    q.role_key AS role_key, q.justification AS justification,
    q.requested_duration_hours AS requested_duration_hours, q.status AS status,
    q.reviewed_by AS reviewed_by, q.review_comment AS review_comment,
    q.created_at AS created_at, q.reviewed_at AS reviewed_at, q.expires_at AS expires_at";

fn bin(bytes: &[u8; 16]) -> Value {
    Value::Binary(bytes.to_vec())
}

fn opt_bin(bytes: Option<&[u8; 16]>) -> Value {
    bytes.map_or(Value::Null, bin)
}

/// The identifier `name` holds, decoded by `from`; a malformed one is a
/// storage error.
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

fn revision_of(row: &Row) -> SidResult<u64> {
    let value = get_int(row, "revision")?;
    u64::try_from(value).map_err(|_| SidError::Storage(format!("revision: {value}")))
}

fn revision(value: u64) -> SidResult<Value> {
    i64::try_from(value)
        .map(Value::Int)
        .map_err(|_| SidError::Validation(format!("revision {value} out of range")))
}

/// A set of names as a list, or none for an empty one.
fn name_list<'a>(names: impl Iterator<Item = &'a str>) -> Value {
    let names: Vec<Value> = names.map(|n| Value::String(n.to_owned())).collect();
    if names.is_empty() {
        Value::Null
    } else {
        Value::Array(names)
    }
}

fn opt_texts(row: &Row, name: &str) -> SidResult<Option<Vec<String>>> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => get_texts(row, name).map(Some),
    }
}

/// Write the `turn` of the node of `label` whose `property` is `value`: a
/// concurrent change of it conflicts. False when there is no such node.
fn take_turn(tx: &Statements<'_>, label: &str, property: &str, value: Value) -> SidResult<bool> {
    let rows = tx.run(
        &format!(
            "MATCH (n:{label}) WHERE n.{property} = $value
             SET n.turn = coalesce(n.turn, 0) + 1 RETURN n.{property} AS id"
        ),
        Params::default().with("value", value),
    )?;
    Ok(!rows.is_empty())
}

/// Hold the node of `label` whose `property` is `value` for the commit;
/// false when there is none.
fn hold(tx: &Statements<'_>, label: &str, property: &str, value: Value) -> SidResult<bool> {
    let rows = tx.run(
        &format!("MATCH (n:{label}) WHERE n.{property} = $value RETURN id(n) AS node"),
        Params::default().with("value", value),
    )?;
    hold_first(tx, &rows)
}

/// Claim the node of `label` whose `property` is `value` for a record
/// created under it, which its deletion removes or detaches; false when
/// there is none.
fn claim(tx: &Statements<'_>, label: &str, property: &str, value: Value) -> SidResult<bool> {
    let rows = tx.run(
        &format!("MATCH (n:{label}) WHERE n.{property} = $value RETURN id(n) AS node"),
        Params::default().with("value", value),
    )?;
    claim_first(tx, &rows)
}

// === Roles ===

fn role(row: &Row) -> SidResult<Role> {
    Ok(Role {
        id: id(row, "id", RoleId::from_slice)?,
        project_id: id(row, "project_id", ProjectId::from_slice)?,
        key: get_text(row, "role_key")?,
        name: get_text(row, "name")?,
        description: get_opt_text(row, "description")?,
        group: get_opt_text(row, "group_label")?,
        permissions: get_texts(row, "permissions")?,
        revision: revision_of(row)?,
        created_at: get_time(row, "created_at")?,
        updated_at: get_time(row, "updated_at")?,
    })
}

pub(super) fn get_role(tx: &Statements<'_>, role_id: RoleId) -> SidResult<Option<Role>> {
    let rows = tx.run(
        &format!("MATCH (r:SidRole) WHERE r.id = $id RETURN {ROLE}"),
        Params::default().with("id", bin(role_id.as_bytes())),
    )?;
    rows.first().map(role).transpose()
}

fn name_key(project: ProjectId, name: &str) -> SidResult<Value> {
    key(&[project.as_bytes(), name.as_bytes()])
}

/// Store a new role of a claimed project in `tx`; its id, or its key or name
/// in the project, already stored is `Conflict`.
fn insert_role(tx: &Statements<'_>, r: &Role) -> SidResult<()> {
    if !claim(tx, "SidProject", "id", bin(r.project_id.as_bytes()))? {
        return Err(SidError::NotFound(format!("project {}", r.project_id)));
    }
    if get_role(tx, r.id)?.is_some() {
        return Err(SidError::Conflict("role already exists".into()));
    }
    tx.run(
        "CREATE (r:SidRole {id: $id, project_id: $project_id, role_key: $role_key,
            project_key: $project_key, name: $name, project_name: $project_name,
            description: $description, group_label: $group_label, permissions: $permissions,
            revision: $revision, created_at: $created_at, updated_at: $updated_at})",
        Params::default()
            .with("id", bin(r.id.as_bytes()))
            .with("project_id", bin(r.project_id.as_bytes()))
            .with("role_key", Value::String(r.key.clone()))
            .with("project_key", name_key(r.project_id, &r.key)?)
            .with("name", Value::String(r.name.clone()))
            .with("project_name", name_key(r.project_id, &r.name)?)
            .with("description", opt_text(r.description.as_deref()))
            .with("group_label", opt_text(r.group.as_deref()))
            .with("permissions", texts(&r.permissions))
            .with("revision", revision(r.revision)?)
            .with("created_at", time(r.created_at))
            .with("updated_at", time(r.updated_at)),
    )?;
    Ok(())
}

/// Write `r`'s editable fields while the stored role is still at
/// `r.revision`, moving the revision on; false when it is not.
fn update_role(tx: &Statements<'_>, r: &Role) -> SidResult<bool> {
    let next = r
        .revision
        .checked_add(1)
        .ok_or_else(|| SidError::Validation("role revision exhausted".into()))?;
    let rows = tx.run(
        "MATCH (r:SidRole) WHERE r.id = $id AND r.revision = $revision
         SET r.name = $name, r.project_name = $project_name, r.description = $description,
             r.group_label = $group_label, r.permissions = $permissions,
             r.updated_at = $updated_at, r.revision = $next
         RETURN r.id AS id",
        Params::default()
            .with("id", bin(r.id.as_bytes()))
            .with("revision", revision(r.revision)?)
            .with("name", Value::String(r.name.clone()))
            .with("project_name", name_key(r.project_id, &r.name)?)
            .with("description", opt_text(r.description.as_deref()))
            .with("group_label", opt_text(r.group.as_deref()))
            .with("permissions", texts(&r.permissions))
            .with("updated_at", time(r.updated_at))
            .with("next", revision(next)?),
    )?;
    Ok(!rows.is_empty())
}

/// Delete role `role_id` in `tx` with its assignments; envelopes naming it
/// lose it, which only narrows them.
fn delete_role_records(tx: &Statements<'_>, role_id: RoleId) -> SidResult<()> {
    for assignment in assignments_where(tx, "a.role_id = $value", bin(role_id.as_bytes()))? {
        delete_assignment(tx, assignment.id)?;
    }
    for query in [
        "MATCH (e:SidAdminRole) WHERE e.role_id = $id DETACH DELETE e",
        "MATCH (r:SidRole) WHERE r.id = $id DETACH DELETE r",
    ] {
        tx.run(query, Params::default().with("id", bin(role_id.as_bytes())))?;
    }
    Ok(())
}

// === Groups ===

fn group(row: &Row) -> SidResult<Group> {
    Ok(Group {
        id: id(row, "id", GroupId::from_slice)?,
        project_id: id(row, "project_id", ProjectId::from_slice)?,
        name: get_text(row, "name")?,
        description: get_opt_text(row, "description")?,
        parent_group_id: opt_id(row, "parent_group_id", GroupId::from_slice)?,
        created_at: get_time(row, "created_at")?,
        updated_at: get_time(row, "updated_at")?,
    })
}

fn get_group(tx: &Statements<'_>, group_id: GroupId) -> SidResult<Option<Group>> {
    let rows = tx.run(
        &format!("MATCH (g:SidGroup) WHERE g.id = $id RETURN {GROUP}"),
        Params::default().with("id", bin(group_id.as_bytes())),
    )?;
    rows.first().map(group).transpose()
}

/// Store a new group of a claimed project in `tx`, under a claimed parent
/// group, whose deletion detaches its subgroups; its id, or its name in the
/// project, already stored is `Conflict`.
pub(super) fn insert_group(tx: &Statements<'_>, g: &Group) -> SidResult<()> {
    if !claim(tx, "SidProject", "id", bin(g.project_id.as_bytes()))? {
        return Err(SidError::NotFound(format!("project {}", g.project_id)));
    }
    if let Some(parent) = g.parent_group_id
        && !claim(tx, "SidGroup", "id", bin(parent.as_bytes()))?
    {
        return Err(SidError::NotFound(format!("group {parent}")));
    }
    if get_group(tx, g.id)?.is_some() {
        return Err(SidError::Conflict("group already exists".into()));
    }
    tx.run(
        "CREATE (g:SidGroup {id: $id, project_id: $project_id, name: $name,
            project_name: $project_name, description: $description,
            parent_group_id: $parent_group_id, turn: 0, created_at: $created_at,
            updated_at: $updated_at})",
        Params::default()
            .with("id", bin(g.id.as_bytes()))
            .with("project_id", bin(g.project_id.as_bytes()))
            .with("name", Value::String(g.name.clone()))
            .with("project_name", name_key(g.project_id, &g.name)?)
            .with("description", opt_text(g.description.as_deref()))
            .with(
                "parent_group_id",
                opt_bin(g.parent_group_id.as_ref().map(|p| p.as_bytes())),
            )
            .with("created_at", time(g.created_at))
            .with("updated_at", time(g.updated_at)),
    )?;
    Ok(())
}

/// Write the name and description of the stored `g` in `tx`; false when it
/// does not exist. Another group of the project holding the name is
/// `Conflict`.
pub(super) fn update_group(tx: &Statements<'_>, g: &Group) -> SidResult<bool> {
    let Some(stored) = get_group(tx, g.id)? else {
        return Ok(false);
    };
    tx.run(
        "MATCH (g:SidGroup) WHERE g.id = $id
         SET g.name = $name, g.project_name = $project_name, g.description = $description,
             g.updated_at = $updated_at",
        Params::default()
            .with("id", bin(g.id.as_bytes()))
            .with("name", Value::String(g.name.clone()))
            .with("project_name", name_key(stored.project_id, &g.name)?)
            .with("description", opt_text(g.description.as_deref()))
            .with("updated_at", time(g.updated_at)),
    )?;
    Ok(true)
}

fn member(row: &Row) -> SidResult<GroupMember> {
    Ok(GroupMember {
        group_id: id(row, "group_id", GroupId::from_slice)?,
        profile_id: id(row, "profile_id", ProfileId::from_slice)?,
        added_at: get_time(row, "added_at")?,
    })
}

fn member_pair(group_id: GroupId, profile: ProfileId) -> SidResult<Value> {
    key(&[group_id.as_bytes(), profile.as_bytes()])
}

/// The stored origin of an assignment made by `source`: sixteen zero bytes
/// stand for one made locally.
fn origin(source: Option<sid_core::models::ProvisioningConnectorId>) -> [u8; 16] {
    source.map_or([0; 16], |connector| *connector.as_bytes())
}

/// Make `SidGroupMember` agree with the assignments (`SidGroupOrigin`) of
/// `profile` to `group_id` in `tx`: a member while any assignment stands. A
/// local one always does; a connector's does while the directory resource
/// it rests on is live and active. `SidGroupMember` is what access
/// decisions read.
fn settle_member(
    tx: &Statements<'_>,
    group_id: GroupId,
    profile: ProfileId,
    added_at: jiff::Timestamp,
) -> SidResult<()> {
    let pair = member_pair(group_id, profile)?;
    let origins = tx.run(
        "MATCH (o:SidGroupOrigin) WHERE o.pair = $pair
         RETURN o.local AS local, o.resource_id AS resource_id",
        Params::default().with("pair", pair.clone()),
    )?;
    let mut stands = false;
    for row in &origins {
        if super::get_bool(row, "local")? {
            stands = true;
            break;
        }
        // A connector's assignment made when the member had no live
        // resource rests on nothing.
        let Some(resource) = super::get_opt_uuid(row, "resource_id")? else {
            continue;
        };
        let found = tx.run(
            "MATCH (d:SidDirectoryUser) WHERE d.id = $id
             RETURN d.deleted_at AS deleted_at, d.active AS active",
            Params::default().with("id", super::uuid(&resource)),
        )?;
        if let Some(d) = found.first()
            && super::get_opt_time(d, "deleted_at")?.is_none()
            && super::get_bool(d, "active")?
        {
            stands = true;
            break;
        }
    }
    let held = !tx
        .run(
            "MATCH (m:SidGroupMember) WHERE m.pair = $pair RETURN m.pair AS pair",
            Params::default().with("pair", pair.clone()),
        )?
        .is_empty();
    if stands && !held {
        tx.run(
            "CREATE (m:SidGroupMember {pair: $pair, group_id: $group, profile_id: $profile,
                added_at: $added_at})",
            Params::default()
                .with("pair", pair)
                .with("group", bin(group_id.as_bytes()))
                .with("profile", bin(profile.as_bytes()))
                .with("added_at", time(added_at)),
        )?;
    } else if !stands && held {
        tx.run(
            "MATCH (m:SidGroupMember) WHERE m.pair = $pair DETACH DELETE m",
            Params::default().with("pair", pair),
        )?;
    }
    Ok(())
}

/// Settle every membership that rests on the directory resource `resource`
/// in `tx`, after its activity or its deletion changed.
pub(super) fn settle_resource_members(
    tx: &Statements<'_>,
    resource: sid_core::models::DirectoryUserId,
) -> SidResult<()> {
    let resting = tx.run(
        "MATCH (o:SidGroupOrigin) WHERE o.resource_id = $id
         RETURN o.group_id AS group_id, o.profile_id AS profile_id",
        Params::default().with("id", super::uuid(&resource.0)),
    )?;
    let now = jiff::Timestamp::now();
    for row in &resting {
        let group_id = id(row, "group_id", GroupId::from_slice)?;
        let profile = id(row, "profile_id", ProfileId::from_slice)?;
        take_turn(tx, "SidGroup", "id", bin(group_id.as_bytes()))?;
        settle_member(tx, group_id, profile, now)?;
    }
    Ok(())
}

/// Record the assignment `m` made by `source` in `tx` (a repeat is no
/// change) and settle the membership. A connector's assignment rests on the
/// member's live directory resource. A grant the new member made to the
/// group stays withheld from it (`RoleAssignment::withheld_from`), so joining
/// needs no check against the group's grants.
pub(super) fn add_member(
    tx: &Statements<'_>,
    m: &GroupMember,
    source: Option<sid_core::models::ProvisioningConnectorId>,
) -> SidResult<()> {
    let missing = || SidError::Validation("a group member is not an existing account".into());
    // The group's turn orders changes of its membership; a grant to the group
    // never takes it.
    if !take_turn(tx, "SidGroup", "id", bin(m.group_id.as_bytes()))? {
        return Err(missing());
    }
    // The member is claimed: its deletion removes its memberships.
    if !claim(tx, "SidProfile", "id", bin(m.profile_id.as_bytes()))? {
        return Err(missing());
    }
    let connector = origin(source);
    let origin_key = key(&[m.group_id.as_bytes(), m.profile_id.as_bytes(), &connector])?;
    let recorded = !tx
        .run(
            "MATCH (o:SidGroupOrigin) WHERE o.key = $key RETURN o.key AS key",
            Params::default().with("key", origin_key.clone()),
        )?
        .is_empty();
    if !recorded {
        let resource = match source {
            None => None,
            Some(_) => tx
                .run(
                    "MATCH (d:SidDirectoryUser) WHERE d.profile_id = $profile
                     RETURN d.id AS id, d.deleted_at AS deleted_at",
                    Params::default().with("profile", bin(m.profile_id.as_bytes())),
                )?
                .iter()
                .find_map(|d| match super::get_opt_time(d, "deleted_at") {
                    Ok(None) => Some(super::get_uuid(d, "id")),
                    Ok(Some(_)) => None,
                    Err(e) => Some(Err(e)),
                })
                .transpose()?,
        };
        tx.run(
            "CREATE (o:SidGroupOrigin {key: $key, pair: $pair, group_id: $group,
                profile_id: $profile, connector_id: $connector, local: $local,
                resource_id: $resource, added_at: $added_at})",
            Params::default()
                .with("key", origin_key)
                .with("pair", member_pair(m.group_id, m.profile_id)?)
                .with("group", bin(m.group_id.as_bytes()))
                .with("profile", bin(m.profile_id.as_bytes()))
                .with("connector", bin(&connector))
                .with("local", Value::Bool(source.is_none()))
                .with(
                    "resource",
                    resource.as_ref().map_or(Value::Null, super::uuid),
                )
                .with("added_at", time(m.added_at)),
        )?;
    }
    settle_member(tx, m.group_id, m.profile_id, m.added_at)
}

/// The accounts `source` assigned to `group_id`, read in `tx` under the
/// group's turn: a change of the group's membership committed before this
/// reading or waits for this write.
pub(super) fn origin_members(
    tx: &Statements<'_>,
    group_id: GroupId,
    source: Option<sid_core::models::ProvisioningConnectorId>,
) -> SidResult<Vec<ProfileId>> {
    take_turn(tx, "SidGroup", "id", bin(group_id.as_bytes()))?;
    tx.run(
        "MATCH (o:SidGroupOrigin) WHERE o.group_id = $group AND o.connector_id = $connector
         RETURN o.profile_id AS profile_id",
        Params::default()
            .with("group", bin(group_id.as_bytes()))
            .with("connector", bin(&origin(source))),
    )?
    .iter()
    .map(|row| id(row, "profile_id", ProfileId::from_slice))
    .collect()
}

/// Withdraw the assignment of `profile` to `group_id` made by `source` in
/// `tx` and settle the membership: another origin's assignment keeps it.
pub(super) fn remove_member(
    tx: &Statements<'_>,
    group_id: GroupId,
    profile: ProfileId,
    source: Option<sid_core::models::ProvisioningConnectorId>,
) -> SidResult<()> {
    take_turn(tx, "SidGroup", "id", bin(group_id.as_bytes()))?;
    tx.run(
        "MATCH (o:SidGroupOrigin) WHERE o.key = $key DETACH DELETE o",
        Params::default().with(
            "key",
            key(&[group_id.as_bytes(), profile.as_bytes(), &origin(source)])?,
        ),
    )?;
    settle_member(tx, group_id, profile, jiff::Timestamp::now())
}

/// The groups `profile` is a member of.
fn memberships(tx: &Statements<'_>, profile: ProfileId) -> SidResult<Vec<GroupMember>> {
    let rows = tx.run(
        &format!("MATCH (m:SidGroupMember) WHERE m.profile_id = $profile RETURN {MEMBER}"),
        Params::default().with("profile", bin(profile.as_bytes())),
    )?;
    rows.iter().map(member).collect()
}

/// Delete group `group_id` in `tx` with its members and assignments; its
/// subgroups become roots. A group an envelope restricts recipients to
/// stays: deleting it would widen the envelope.
fn delete_group_records(tx: &Statements<'_>, group_id: GroupId) -> SidResult<()> {
    let restricting = tx.run(
        "MATCH (a:SidRoleAssignment) WHERE a.admin_group = $id RETURN a.id AS id",
        Params::default().with("id", bin(group_id.as_bytes())),
    )?;
    if !restricting.is_empty() {
        return Err(SidError::Conflict(
            "the group restricts the recipients of an administrative assignment".into(),
        ));
    }
    for assignment in assignments_where(tx, "a.group_id = $value", bin(group_id.as_bytes()))? {
        delete_assignment(tx, assignment.id)?;
    }
    delete_sets_of(tx, &RoleAssignmentPrincipal::Group(group_id))?;
    for query in [
        "MATCH (m:SidGroupMember) WHERE m.group_id = $id DETACH DELETE m",
        "MATCH (o:SidGroupOrigin) WHERE o.group_id = $id DETACH DELETE o",
        "MATCH (g:SidGroup) WHERE g.parent_group_id = $id SET g.parent_group_id = null",
        "MATCH (g:SidGroup) WHERE g.id = $id DETACH DELETE g",
    ] {
        tx.run(
            query,
            Params::default().with("id", bin(group_id.as_bytes())),
        )?;
    }
    Ok(())
}

// === Role assignments ===

fn principal(row: &Row) -> SidResult<RoleAssignmentPrincipal> {
    if let Some(p) = opt_id(row, "profile_id", ProfileId::from_slice)? {
        return Ok(RoleAssignmentPrincipal::Profile(p));
    }
    if let Some(g) = opt_id(row, "group_id", GroupId::from_slice)? {
        return Ok(RoleAssignmentPrincipal::Group(g));
    }
    if let Some(m) = opt_id(row, "machine_user_id", MachineUserId::from_slice)? {
        return Ok(RoleAssignmentPrincipal::MachineUser(m));
    }
    if let Some(client) = get_opt_text(row, "oauth_client_id")? {
        return Ok(RoleAssignmentPrincipal::OAuthClient(client));
    }
    if let Some(c) = opt_id(row, "connector_id", ProvisioningConnectorId::from_slice)? {
        return Ok(RoleAssignmentPrincipal::ProvisioningConnector(c));
    }
    Err(SidError::Storage(
        "role assignment without a principal".into(),
    ))
}

/// Every name of `name`'s list parsed by `parse`; an unknown one is an
/// error, never dropped: a dropped bound would widen what it limits.
fn parsed_set<T: Ord>(
    row: &Row,
    name: &str,
    parse: fn(&str) -> Option<T>,
) -> SidResult<BTreeSet<T>> {
    opt_texts(row, name)?
        .unwrap_or_default()
        .iter()
        .map(|s| parse(s).ok_or_else(|| SidError::Storage(format!("{name}: unknown {s}"))))
        .collect()
}

/// The assignments `rows` hold, the roles of all their envelopes read in
/// `tx` together.
fn assignments(tx: &Statements<'_>, rows: &[Row]) -> SidResult<Vec<RoleAssignment>> {
    let mut administering = Vec::new();
    for row in rows {
        if get_bool(row, "administers")? {
            let assignment_id = id(row, "id", RoleAssignmentId::from_slice)?;
            administering.push(bin(assignment_id.as_bytes()));
        }
    }
    let mut roles: HashMap<RoleAssignmentId, BTreeSet<RoleId>> =
        HashMap::with_capacity(administering.len());
    for row in &tx.run_for_keys(
        "MATCH (e:SidAdminRole) WHERE e.assignment_id IN $keys
         RETURN e.assignment_id AS assignment_id, e.role_id AS role_id",
        &administering,
    )? {
        roles
            .entry(id(row, "assignment_id", RoleAssignmentId::from_slice)?)
            .or_default()
            .insert(id(row, "role_id", RoleId::from_slice)?);
    }
    rows.iter().map(|row| assignment(row, &mut roles)).collect()
}

/// The assignment `row` holds, its envelope's roles taken from `roles`.
fn assignment(
    row: &Row,
    roles: &mut HashMap<RoleAssignmentId, BTreeSet<RoleId>>,
) -> SidResult<RoleAssignment> {
    let assignment_id = id(row, "id", RoleAssignmentId::from_slice)?;
    let admin = if get_bool(row, "administers")? {
        Some(AdminEnvelope {
            operations: parsed_set(row, "admin_operations", AdminOperation::parse)?,
            roles: roles.remove(&assignment_id).unwrap_or_default(),
            permission_ceiling: opt_texts(row, "admin_ceiling")?
                .unwrap_or_default()
                .into_iter()
                .collect(),
            recipient_kinds: parsed_set(row, "admin_recipient_kinds", RecipientKind::parse)?,
            recipient_group: opt_id(row, "admin_group", GroupId::from_slice)?,
            max_validity_secs: get_opt_int(row, "admin_validity")?,
        })
    } else {
        None
    };
    let policy_operations = parsed_set(row, "policy_operations", PolicyOperation::parse)?;
    Ok(RoleAssignment {
        id: assignment_id,
        principal: principal(row)?,
        role_id: id(row, "role_id", RoleId::from_slice)?,
        scope: get_opt_text(row, "scope")?,
        expires_at: get_opt_time(row, "expires_at")?,
        created_at: get_time(row, "created_at")?,
        admin,
        policy_admin: (!policy_operations.is_empty()).then_some(PolicyAuthority {
            operations: policy_operations,
        }),
        provenance: get_opt_text(row, "granted_by")?
            .map(|granted_by| {
                Ok::<_, SidError>(AssignmentProvenance {
                    granted_by,
                    basis: opt_id(row, "basis_id", RoleAssignmentId::from_slice)?,
                    depends_on: opt_id(row, "depends_on_id", RoleAssignmentId::from_slice)?,
                    ceiling: opt_texts(row, "ceiling")?.map(|c| c.into_iter().collect()),
                })
            })
            .transpose()?,
        withheld_from: opt_id(row, "withheld_from", ProfileId::from_slice)?,
        revision: revision_of(row)?,
    })
}

fn get_assignment(
    tx: &Statements<'_>,
    assignment_id: RoleAssignmentId,
) -> SidResult<Option<RoleAssignment>> {
    let rows = tx.run(
        &format!("MATCH (a:SidRoleAssignment) WHERE a.id = $id RETURN {ASSIGNMENT}"),
        Params::default().with("id", bin(assignment_id.as_bytes())),
    )?;
    Ok(assignments(tx, &rows)?.pop())
}

/// The assignments `filter` (over `a`, with its `$value`) selects.
fn assignments_where(
    tx: &Statements<'_>,
    filter: &str,
    value: Value,
) -> SidResult<Vec<RoleAssignment>> {
    let rows = tx.run(
        &format!("MATCH (a:SidRoleAssignment) WHERE {filter} RETURN {ASSIGNMENT}"),
        Params::default().with("value", value),
    )?;
    assignments(tx, &rows)
}

/// Write what removing or adding an assignment of `principal` to `role_id`
/// changes beside it: its role's turn, its group's, its connector's
/// revision. The role or principal may be gone already in a cascade.
fn touch_references(
    tx: &Statements<'_>,
    role_id: RoleId,
    principal: &RoleAssignmentPrincipal,
) -> SidResult<()> {
    take_turn(tx, "SidRole", "id", bin(role_id.as_bytes()))?;
    match principal {
        RoleAssignmentPrincipal::Group(g) => {
            take_turn(tx, "SidGroup", "id", bin(g.as_bytes()))?;
        }
        RoleAssignmentPrincipal::ProvisioningConnector(c) => {
            bump_connector(tx, *c)?;
        }
        RoleAssignmentPrincipal::Profile(_)
        | RoleAssignmentPrincipal::MachineUser(_)
        | RoleAssignmentPrincipal::OAuthClient(_) => {}
    }
    Ok(())
}

/// The assignments of `set`: its holder's, in its exact scope.
fn set_assignments(tx: &Statements<'_>, set: &AssignmentSet) -> SidResult<Vec<RoleAssignment>> {
    let (filter, value) = match &set.principal {
        RoleAssignmentPrincipal::Profile(id) => ("a.profile_id = $value", bin(id.as_bytes())),
        RoleAssignmentPrincipal::Group(id) => ("a.group_id = $value", bin(id.as_bytes())),
        RoleAssignmentPrincipal::MachineUser(id) => {
            ("a.machine_user_id = $value", bin(id.as_bytes()))
        }
        RoleAssignmentPrincipal::OAuthClient(id) => {
            ("a.oauth_client_id = $value", Value::String(id.clone()))
        }
        RoleAssignmentPrincipal::ProvisioningConnector(id) => {
            ("a.connector_id = $value", bin(id.as_bytes()))
        }
    };
    let mut held = assignments_where(tx, filter, value)?;
    held.retain(|a| set.holds(a));
    Ok(held)
}

/// The revision of `set`, 0 for a set never changed.
fn set_revision(tx: &Statements<'_>, set: &AssignmentSet) -> SidResult<u64> {
    let rows = tx.run(
        "MATCH (s:SidAssignmentSet) WHERE s.key = $key RETURN s.revision AS revision",
        Params::default().with("key", Value::Binary(set.key())),
    )?;
    rows.first().map_or(Ok(0), revision_of)
}

/// Move `set`'s revision on, answering the new one: every stored or removed
/// assignment of it does. The node names its holder, so a deleted holder's
/// sets go with it.
fn bump_set(tx: &Statements<'_>, set: &AssignmentSet) -> SidResult<u64> {
    let key = Value::Binary(set.key());
    let rows = tx.run(
        "MATCH (s:SidAssignmentSet) WHERE s.key = $key
         SET s.revision = s.revision + 1 RETURN s.revision AS revision",
        Params::default().with("key", key.clone()),
    )?;
    if let Some(row) = rows.first() {
        return revision_of(row);
    }
    // Another first change committing meanwhile reruns this one, which then
    // finds its node.
    tx.create_absent(
        "CREATE (s:SidAssignmentSet {key: $key, holder: $holder, revision: 1})",
        Params::default()
            .with("key", key)
            .with("holder", set_holder(&set.principal)),
    )?;
    Ok(1)
}

/// Write `set`'s revision as `next`.
fn put_set(tx: &Statements<'_>, set: &AssignmentSet, next: u64) -> SidResult<()> {
    let key = Value::Binary(set.key());
    let rows = tx.run(
        "MATCH (s:SidAssignmentSet) WHERE s.key = $key SET s.revision = $next
         RETURN s.revision AS revision",
        Params::default()
            .with("key", key.clone())
            .with("next", revision(next)?),
    )?;
    if rows.is_empty() {
        // As in `bump_set`: a concurrent first change reruns this one.
        tx.create_absent(
            "CREATE (s:SidAssignmentSet {key: $key, holder: $holder, revision: $next})",
            Params::default()
                .with("key", key)
                .with("holder", set_holder(&set.principal))
                .with("next", revision(next)?),
        )?;
    }
    Ok(())
}

/// The holder every set of `principal` names: the key of its unscoped set.
fn set_holder(principal: &RoleAssignmentPrincipal) -> Value {
    Value::Binary(
        AssignmentSet {
            principal: principal.clone(),
            scope: None,
        }
        .key(),
    )
}

/// Delete in `tx` the revisions of `principal`'s sets: the holder is gone.
fn delete_sets_of(tx: &Statements<'_>, principal: &RoleAssignmentPrincipal) -> SidResult<()> {
    tx.run(
        "MATCH (s:SidAssignmentSet) WHERE s.holder = $holder DETACH DELETE s",
        Params::default().with("holder", set_holder(principal)),
    )?;
    Ok(())
}

/// Move connector `c`'s revision on: its grants changed. False when there
/// is no such connector.
fn bump_connector(tx: &Statements<'_>, c: ProvisioningConnectorId) -> SidResult<bool> {
    let rows = tx.run(
        "MATCH (c:SidProvisioningConnector) WHERE c.id = $id
         SET c.revision = c.revision + 1 RETURN c.id AS id",
        Params::default().with("id", bin(c.as_bytes())),
    )?;
    Ok(!rows.is_empty())
}

/// Store `a` in `tx`. An existing id is `Conflict`; a missing role,
/// principal or referenced assignment is refused. What deletes or refuses
/// its deletion over the assignments it reads is claimed: the principal, the
/// assignment it depends on, the restricting group and the administered
/// roles. `created` names a Profile this transaction created itself, which
/// needs no claim.
pub(super) fn insert_assignment(
    tx: &Statements<'_>,
    a: &RoleAssignment,
    created: Option<ProfileId>,
) -> SidResult<()> {
    store_assignment(tx, a, created, ConnectorRevision::Advance)
}

/// What storing an assignment does to the connector holding it.
#[derive(Clone, Copy)]
enum ConnectorRevision {
    /// Its grants changed: the revision moves on.
    Advance,
    /// A restored connector's revision already counts the assignment.
    AsRecorded,
}

fn store_assignment(
    tx: &Statements<'_>,
    a: &RoleAssignment,
    created: Option<ProfileId>,
    holder: ConnectorRevision,
) -> SidResult<()> {
    if get_assignment(tx, a.id)?.is_some() {
        return Err(SidError::Conflict("role assignment already exists".into()));
    }
    if !take_turn(tx, "SidRole", "id", bin(a.role_id.as_bytes()))? {
        return Err(SidError::NotFound(format!("role {}", a.role_id)));
    }
    let (mut profile, mut group_id, mut machine, mut client, mut connector) =
        (None, None, None, None, None);
    let present = match &a.principal {
        RoleAssignmentPrincipal::Profile(p) => {
            profile = Some(p);
            created == Some(*p) || claim(tx, "SidProfile", "id", bin(p.as_bytes()))?
        }
        RoleAssignmentPrincipal::Group(g) => {
            group_id = Some(g);
            take_turn(tx, "SidGroup", "id", bin(g.as_bytes()))?
        }
        // A machine user is referenced, not owned: its assignments outlive
        // nothing they need.
        RoleAssignmentPrincipal::MachineUser(m) => {
            machine = Some(m);
            true
        }
        RoleAssignmentPrincipal::OAuthClient(c) => {
            client = Some(c.as_str());
            claim(tx, "SidClient", "client_id", Value::String(c.clone()))?
        }
        RoleAssignmentPrincipal::ProvisioningConnector(c) => {
            connector = Some(c);
            match holder {
                ConnectorRevision::Advance => bump_connector(tx, *c)?,
                ConnectorRevision::AsRecorded => {
                    claim(tx, "SidProvisioningConnector", "id", bin(c.as_bytes()))?
                }
            }
        }
    };
    if !present {
        return Err(SidError::NotFound("the assignment's principal".into()));
    }
    let provenance = a.provenance.as_ref();
    if let Some(source) = provenance.and_then(|p| p.depends_on)
        && !claim(tx, "SidRoleAssignment", "id", bin(source.as_bytes()))?
    {
        return Err(SidError::NotFound(format!("role assignment {source}")));
    }
    // An empty ceiling would read back as no ceiling at all.
    if provenance
        .and_then(|p| p.ceiling.as_ref())
        .is_some_and(|c| c.is_empty())
    {
        return Err(SidError::Validation(
            "an approved ceiling names no permission".into(),
        ));
    }
    if let Some(envelope) = &a.admin {
        envelope
            .validate()
            .map_err(|e| SidError::Validation(e.to_string()))?;
        if let Some(restricted) = envelope.recipient_group
            && group_id != Some(&restricted)
            && !claim(tx, "SidGroup", "id", bin(restricted.as_bytes()))?
        {
            return Err(SidError::NotFound(format!("group {restricted}")));
        }
        for administered in &envelope.roles {
            if *administered != a.role_id
                && !claim(tx, "SidRole", "id", bin(administered.as_bytes()))?
            {
                return Err(SidError::NotFound(format!("role {administered}")));
            }
            tx.run(
                "CREATE (e:SidAdminRole {pair: $pair, assignment_id: $assignment,
                    role_id: $role})",
                Params::default()
                    .with("pair", key(&[a.id.as_bytes(), administered.as_bytes()])?)
                    .with("assignment", bin(a.id.as_bytes()))
                    .with("role", bin(administered.as_bytes())),
            )?;
        }
    }
    let envelope = a.admin.as_ref();
    tx.run(
        "CREATE (a:SidRoleAssignment {id: $id, profile_id: $profile_id, group_id: $group_id,
            machine_user_id: $machine_user_id, oauth_client_id: $oauth_client_id,
            connector_id: $connector_id, role_id: $role_id, scope: $scope,
            expires_at: $expires_at, created_at: $created_at, granted_by: $granted_by,
            basis_id: $basis_id, depends_on_id: $depends_on_id, ceiling: $ceiling,
            withheld_from: $withheld_from,
            policy_operations: $policy_operations, administers: $administers,
            admin_operations: $admin_operations, admin_ceiling: $admin_ceiling,
            admin_recipient_kinds: $admin_recipient_kinds, admin_group: $admin_group,
            admin_validity: $admin_validity, revision: $revision})",
        Params::default()
            .with("id", bin(a.id.as_bytes()))
            .with("profile_id", opt_bin(profile.map(|p| p.as_bytes())))
            .with("group_id", opt_bin(group_id.map(|g| g.as_bytes())))
            .with("machine_user_id", opt_bin(machine.map(|m| m.as_bytes())))
            .with("oauth_client_id", opt_text(client))
            .with("connector_id", opt_bin(connector.map(|c| c.as_bytes())))
            .with("role_id", bin(a.role_id.as_bytes()))
            .with("scope", opt_text(a.scope.as_deref()))
            .with("expires_at", opt_time(a.expires_at))
            .with("created_at", time(a.created_at))
            .with(
                "granted_by",
                opt_text(provenance.map(|p| p.granted_by.as_str())),
            )
            .with(
                "basis_id",
                opt_bin(
                    provenance
                        .and_then(|p| p.basis.as_ref())
                        .map(|b| b.as_bytes()),
                ),
            )
            .with(
                "depends_on_id",
                opt_bin(
                    provenance
                        .and_then(|p| p.depends_on.as_ref())
                        .map(|d| d.as_bytes()),
                ),
            )
            .with(
                "ceiling",
                provenance
                    .and_then(|p| p.ceiling.as_ref())
                    .map_or(Value::Null, |c| name_list(c.iter().map(String::as_str))),
            )
            .with(
                "withheld_from",
                opt_bin(a.withheld_from.as_ref().map(|p| p.as_bytes())),
            )
            .with(
                "policy_operations",
                a.policy_admin.as_ref().map_or(Value::Null, |p| {
                    name_list(p.operations.iter().map(|o| o.as_str()))
                }),
            )
            .with("administers", Value::Bool(envelope.is_some()))
            .with(
                "admin_operations",
                envelope.map_or(Value::Null, |e| {
                    name_list(e.operations.iter().map(|o| o.as_str()))
                }),
            )
            .with(
                "admin_ceiling",
                envelope.map_or(Value::Null, |e| {
                    name_list(e.permission_ceiling.iter().map(String::as_str))
                }),
            )
            .with(
                "admin_recipient_kinds",
                envelope.map_or(Value::Null, |e| {
                    name_list(e.recipient_kinds.iter().map(|k| k.as_str()))
                }),
            )
            .with(
                "admin_group",
                opt_bin(
                    envelope
                        .and_then(|e| e.recipient_group.as_ref())
                        .map(|g| g.as_bytes()),
                ),
            )
            .with(
                "admin_validity",
                envelope
                    .and_then(|e| e.max_validity_secs)
                    .map_or(Value::Null, Value::Int),
            )
            .with("revision", revision(a.revision)?),
    )?;
    bump_set(tx, &AssignmentSet::of(a))?;
    Ok(())
}

/// Delete assignment `assignment_id` in `tx` with every administrative
/// assignment redelegated from it, at any depth; the removed one when it
/// was stored.
fn delete_assignment(
    tx: &Statements<'_>,
    assignment_id: RoleAssignmentId,
) -> SidResult<Option<RoleAssignment>> {
    let Some(removed) = get_assignment(tx, assignment_id)? else {
        return Ok(None);
    };
    let mut pending = vec![removed.clone()];
    while let Some(next) = pending.pop() {
        pending.extend(assignments_where(
            tx,
            "a.depends_on_id = $value",
            bin(next.id.as_bytes()),
        )?);
        touch_references(tx, next.role_id, &next.principal)?;
        bump_set(tx, &AssignmentSet::of(&next))?;
        for query in [
            "MATCH (e:SidAdminRole) WHERE e.assignment_id = $id DETACH DELETE e",
            "MATCH (a:SidRoleAssignment) WHERE a.id = $id DETACH DELETE a",
        ] {
            tx.run(query, Params::default().with("id", bin(next.id.as_bytes())))?;
        }
    }
    Ok(Some(removed))
}

/// The live installation administrator assignments, held by `profile` when
/// one is given.
fn administrator_assignments(
    tx: &Statements<'_>,
    profile: Option<ProfileId>,
) -> SidResult<Vec<RoleAssignment>> {
    let now = Timestamp::now();
    Ok(assignments_where(
        tx,
        "a.role_id = $value",
        bin(Role::installation_administrator().id.as_bytes()),
    )?
    .into_iter()
    .filter(|a| a.scope.as_deref() == Some(INSTALLATION_SCOPE))
    .filter(|a| a.expires_at.is_none_or(|t| t > now))
    .filter(|a| match profile {
        Some(p) => a.principal == RoleAssignmentPrincipal::Profile(p),
        None => true,
    })
    .collect())
}

/// Whether a live installation administrator assignment exists, held by
/// `profile` when one is given.
pub(super) fn administrator_exists(
    tx: &Statements<'_>,
    profile: Option<ProfileId>,
) -> SidResult<bool> {
    Ok(!administrator_assignments(tx, profile)?.is_empty())
}

/// Make `profile` an installation administrator in `tx`: the built-in role
/// is stored if it is not, then assigned across the installation. `created`
/// as for [`insert_assignment`].
pub(super) fn grant_installation_administrator(
    tx: &Statements<'_>,
    profile: ProfileId,
    created: Option<ProfileId>,
) -> SidResult<()> {
    let administrator = Role::installation_administrator();
    if get_role(tx, administrator.id)?.is_none() {
        insert_role(tx, &administrator)?;
    }
    insert_assignment(
        tx,
        &RoleAssignment::new(RoleAssignmentPrincipal::Profile(profile), administrator.id)
            .on_installation(),
        created,
    )
}

/// Refuse removing assignment `assignment_id` when it is the installation's
/// last live administrator assignment held by an active or suspended
/// Profile. Removals write the role, and the holders' Profiles are held, so
/// what is counted stays as counted until the commit.
fn keep_last_administrator(tx: &Statements<'_>, assignment_id: RoleAssignmentId) -> SidResult<()> {
    let administrators = held_administrator_assignments(tx)?;
    crate::check_other_administrator_assignment(assignment_id, &administrators)
}

/// The live installation administrator assignments of existing Profiles,
/// each with its holder's status, the Profiles held for the commit.
fn held_administrator_assignments(tx: &Statements<'_>) -> SidResult<Vec<(uuid::Uuid, String)>> {
    let unenrolled = super::enrollment::unenrolled_work(tx)?;
    let mut administrators = Vec::new();
    for a in administrator_assignments(tx, None)? {
        let RoleAssignmentPrincipal::Profile(holder) = a.principal else {
            continue;
        };
        let rows = tx.run(
            "MATCH (p:SidProfile) WHERE p.id = $id RETURN id(p) AS node, p.status AS status",
            Params::default().with("id", bin(holder.as_bytes())),
        )?;
        if hold_first(tx, &rows)? {
            administrators.push((
                a.id.into_uuid(),
                administrator_status(holder, unenrolled, get_text(&rows[0], "status")?),
            ));
        }
    }
    Ok(administrators)
}

/// The status of administrator `holder` as the last-administrator guard
/// counts it: its stored `status`, except `unenrolled` for the installation's
/// Work still holding no sign-in (`unenrolled`).
fn administrator_status(
    holder: ProfileId,
    unenrolled: Option<ProfileId>,
    status: String,
) -> String {
    if unenrolled == Some(holder) {
        "unenrolled".to_owned()
    } else {
        status
    }
}

/// The Profiles holding a live installation administrator assignment, with
/// their status as the guard counts it. The administrator role's turn and each Profile are
/// held by the caller's commit, so an assignment removed or an
/// administrator's status changed meanwhile conflicts with it.
pub(super) fn held_administrators(tx: &Statements<'_>) -> SidResult<Vec<(ProfileId, String)>> {
    take_turn(
        tx,
        "SidRole",
        "id",
        bin(Role::installation_administrator().id.as_bytes()),
    )?;
    let unenrolled = super::enrollment::unenrolled_work(tx)?;
    let mut held = Vec::new();
    for a in administrator_assignments(tx, None)? {
        let RoleAssignmentPrincipal::Profile(holder) = a.principal else {
            continue;
        };
        let rows = tx.run(
            "MATCH (p:SidProfile) WHERE p.id = $id RETURN id(p) AS node, p.status AS status",
            Params::default().with("id", bin(holder.as_bytes())),
        )?;
        if hold_first(tx, &rows)? {
            held.push((
                holder,
                administrator_status(holder, unenrolled, get_text(&rows[0], "status")?),
            ));
        }
    }
    Ok(held)
}

/// Check in `tx` that `basis` still holds: its assignment unexpired at the
/// checked revision and, when it reached the actor through a group, the
/// actor still a member. Both are held for the commit.
pub(super) fn check_authority(tx: &Statements<'_>, basis: &AuthorityBasis) -> SidResult<()> {
    let rows = tx.run(
        "MATCH (a:SidRoleAssignment) WHERE a.id = $id
         RETURN id(a) AS node, a.revision AS revision, a.expires_at AS expires_at",
        Params::default().with("id", bin(basis.assignment.as_bytes())),
    )?;
    let current = match rows.first() {
        Some(row) => {
            let live = get_opt_time(row, "expires_at")?.is_none_or(|t| t > Timestamp::now());
            live && revision_of(row)? == basis.revision && hold_first(tx, &rows)?
        }
        None => false,
    };
    if !current {
        return Err(SidError::Fenced(
            "the authorizing assignment changed since it was checked".into(),
        ));
    }
    if let Some((group_id, actor)) = basis.member
        && !hold(tx, "SidGroupMember", "pair", member_pair(group_id, actor)?)?
    {
        return Err(SidError::Fenced(
            "the actor left the group holding its authority".into(),
        ));
    }
    Ok(())
}

/// Check in `tx` that `fence` still holds. The role and the recipient group
/// are written by the change the fence guards, so a concurrent change of
/// either conflicts with it.
fn check_assignment_fence(tx: &Statements<'_>, fence: &AssignmentFence) -> SidResult<()> {
    check_authority(tx, &fence.basis)?;
    let (role_id, checked) = &fence.role;
    let same = get_role(tx, *role_id)?
        .is_some_and(|r| r.permissions.into_iter().collect::<BTreeSet<_>>() == *checked);
    if !same {
        return Err(SidError::Fenced(
            "the role's permissions changed since it was checked".into(),
        ));
    }
    if let Some((group_id, recipient)) = fence.recipient_membership
        && !hold(
            tx,
            "SidGroupMember",
            "pair",
            member_pair(group_id, recipient)?,
        )?
    {
        return Err(SidError::Fenced(
            "the recipient left the eligible group since it was checked".into(),
        ));
    }
    Ok(())
}

// === Cascades ===

/// Delete in `tx` what `profile` holds here: its memberships, assignments
/// and access requests.
pub(super) fn delete_profile_records(tx: &Statements<'_>, profile: ProfileId) -> SidResult<()> {
    // Every assignment of the profile, standing or not, and the memberships
    // they gave, under each group's turn.
    let assigned = tx.run(
        "MATCH (o:SidGroupOrigin) WHERE o.profile_id = $profile RETURN o.group_id AS group_id",
        Params::default().with("profile", bin(profile.as_bytes())),
    )?;
    let mut groups = Vec::new();
    for row in &assigned {
        groups.push(id(row, "group_id", GroupId::from_slice)?);
    }
    groups.extend(memberships(tx, profile)?.into_iter().map(|m| m.group_id));
    groups.sort();
    groups.dedup();
    for group_id in groups {
        take_turn(tx, "SidGroup", "id", bin(group_id.as_bytes()))?;
        let pair = member_pair(group_id, profile)?;
        for query in [
            "MATCH (o:SidGroupOrigin) WHERE o.pair = $pair DETACH DELETE o",
            "MATCH (m:SidGroupMember) WHERE m.pair = $pair DETACH DELETE m",
        ] {
            tx.run(query, Params::default().with("pair", pair.clone()))?;
        }
    }
    for a in assignments_where(tx, "a.profile_id = $value", bin(profile.as_bytes()))? {
        delete_assignment(tx, a.id)?;
    }
    delete_sets_of(tx, &RoleAssignmentPrincipal::Profile(profile))?;
    tx.run(
        "MATCH (q:SidAccessRequest) WHERE q.requester_id = $id DETACH DELETE q",
        Params::default().with("id", bin(profile.as_bytes())),
    )?;
    Ok(())
}

/// Delete in `tx` the roles, groups, policies and access requests of
/// `project`.
pub(super) fn delete_project_records(tx: &Statements<'_>, project: ProjectId) -> SidResult<()> {
    let of_project = |label: &str, alias: &str| -> SidResult<Vec<Row>> {
        tx.run(
            &format!(
                "MATCH ({alias}:{label}) WHERE {alias}.project_id = $id RETURN {alias}.id AS id"
            ),
            Params::default().with("id", bin(project.as_bytes())),
        )
    };
    for row in of_project("SidGroup", "g")? {
        delete_group_records(tx, id(&row, "id", GroupId::from_slice)?)?;
    }
    for row in of_project("SidRole", "r")? {
        delete_role_records(tx, id(&row, "id", RoleId::from_slice)?)?;
    }
    for query in [
        "MATCH (c:SidCedarPolicy) WHERE c.project_id = $id DETACH DELETE c",
        "MATCH (q:SidAccessRequest) WHERE q.project_id = $id DETACH DELETE q",
    ] {
        tx.run(query, Params::default().with("id", bin(project.as_bytes())))?;
    }
    Ok(())
}

/// Delete in `tx` the assignments OAuth client `client_id` holds.
pub(super) fn delete_client_records(tx: &Statements<'_>, client_id: &str) -> SidResult<()> {
    for a in assignments_where(
        tx,
        "a.oauth_client_id = $value",
        Value::String(client_id.to_owned()),
    )? {
        delete_assignment(tx, a.id)?;
    }
    delete_sets_of(
        tx,
        &RoleAssignmentPrincipal::OAuthClient(client_id.to_owned()),
    )
}

// === Cedar policies ===

fn policy(row: &Row) -> SidResult<CedarPolicy> {
    let scope = PolicyScope::from_columns(
        opt_id(row, "project_id", ProjectId::from_slice)?,
        opt_id(row, "resource_id", ResourceId::from_slice)?,
    )
    .map_err(SidError::Storage)?;
    Ok(CedarPolicy {
        id: id(row, "id", CedarPolicyId::from_slice)?,
        scope,
        name: get_text(row, "name")?,
        description: get_opt_text(row, "description")?,
        policy_text: get_text(row, "policy_text")?,
        effect: get_parsed(row, "effect")?,
        enabled: get_bool(row, "enabled")?,
        revision: revision_of(row)?,
        created_at: get_time(row, "created_at")?,
        updated_at: get_time(row, "updated_at")?,
    })
}

/// The scope's kind, the part of a policy's identity beside its name.
fn scope_kind(scope: PolicyScope) -> &'static str {
    match scope {
        PolicyScope::Installation => "installation",
        PolicyScope::Project(_) => "project",
        PolicyScope::Resource(_) => "resource",
    }
}

fn scope_value(scope: PolicyScope) -> Option<[u8; 16]> {
    match scope {
        PolicyScope::Installation => None,
        PolicyScope::Project(p) => Some(*p.as_bytes()),
        PolicyScope::Resource(r) => Some(*r.as_bytes()),
    }
}

fn get_policy(tx: &Statements<'_>, policy_id: CedarPolicyId) -> SidResult<Option<CedarPolicy>> {
    let rows = tx.run(
        &format!("MATCH (c:SidCedarPolicy) WHERE c.id = $id RETURN {POLICY}"),
        Params::default().with("id", bin(policy_id.as_bytes())),
    )?;
    rows.first().map(policy).transpose()
}

// === Access requests ===

fn request(row: &Row) -> SidResult<AccessRequest> {
    let status = get_text(row, "status")?;
    Ok(AccessRequest {
        id: id(row, "id", AccessRequestId::from_slice)?,
        requester_id: id(row, "requester_id", ProfileId::from_slice)?,
        project_id: id(row, "project_id", ProjectId::from_slice)?,
        role_key: get_text(row, "role_key")?,
        justification: get_opt_text(row, "justification")?,
        requested_duration_hours: get_opt_int(row, "requested_duration_hours")?
            .map(u32::try_from)
            .transpose()
            .map_err(|e| SidError::Storage(format!("requested_duration_hours: {e}")))?,
        status: AccessRequestStatus::from_str_loose(&status)
            .ok_or_else(|| SidError::Storage(format!("unknown access request status: {status}")))?,
        reviewed_by: opt_id(row, "reviewed_by", ProfileId::from_slice)?,
        review_comment: get_opt_text(row, "review_comment")?,
        created_at: get_time(row, "created_at")?,
        reviewed_at: get_opt_time(row, "reviewed_at")?,
        expires_at: get_opt_time(row, "expires_at")?,
    })
}

/// Record `request`'s decision on a request still pending; false, writing
/// nothing, when it was already decided.
fn decide(tx: &Statements<'_>, request: &AccessRequest) -> SidResult<bool> {
    let rows = tx.run(
        "MATCH (q:SidAccessRequest) WHERE q.id = $id AND q.status = 'pending'
         SET q.status = $status, q.reviewed_by = $reviewed_by,
             q.review_comment = $review_comment, q.reviewed_at = $reviewed_at
         RETURN q.id AS id",
        Params::default()
            .with("id", bin(request.id.as_bytes()))
            .with("status", Value::String(request.status.as_str().into()))
            .with(
                "reviewed_by",
                opt_bin(request.reviewed_by.as_ref().map(|p| p.as_bytes())),
            )
            .with(
                "review_comment",
                opt_text(request.review_comment.as_deref()),
            )
            .with("reviewed_at", opt_time(request.reviewed_at)),
    )?;
    Ok(!rows.is_empty())
}

impl CoordinodeBackend {
    // === Roles ===

    pub(super) async fn get_role(&self, role_id: RoleId) -> SidResult<Option<Role>> {
        self.read(move |tx| get_role(tx, role_id)).await
    }

    /// The stored roles among `ids`: an assignment check reads the roles of
    /// many grants at once.
    pub(super) async fn get_roles(&self, ids: &[RoleId]) -> SidResult<Vec<Role>> {
        let ids = ids.iter().map(|id| bin(id.as_bytes())).collect();
        self.read_for_keys(ids, |tx, ids| {
            tx.run_for_keys(
                &format!("MATCH (r:SidRole) WHERE r.id IN $keys RETURN {ROLE}"),
                ids,
            )?
            .iter()
            .map(role)
            .collect()
        })
        .await
    }

    pub(super) async fn get_role_by_name(
        &self,
        project: ProjectId,
        name: &str,
    ) -> SidResult<Option<Role>> {
        let name = name.to_owned();
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (r:SidRole) WHERE r.project_name = $key RETURN {ROLE}"),
                Params::default().with("key", name_key(project, &name)?),
            )?;
            rows.first().map(role).transpose()
        })
        .await
    }

    pub(super) async fn create_role(&self, r: &Role, ctx: MutationContext) -> SidResult<()> {
        let r = r.clone();
        self.mutate(format!("role:{}", r.id), ctx, move |tx| insert_role(tx, &r))
            .await
    }

    pub(super) async fn update_role(&self, r: &Role, ctx: MutationContext) -> SidResult<bool> {
        let r = r.clone();
        self.transaction(move |tx| {
            if !update_role(tx, &r)? {
                return Ok(Decision::Abandon(false));
            }
            finalize(tx, &format!("role:{}", r.id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn update_role_fenced(
        &self,
        r: &Role,
        fence: &RoleEditFence,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let (r, fence) = (r.clone(), fence.clone());
        self.transaction(move |tx| {
            check_authority(tx, &fence.authority)?;
            if let Some(bounded) = &fence.bounded {
                // Assignments of the role write it: one created meanwhile
                // conflicts with this edit, which writes it too.
                let under_ceiling =
                    assignments_where(tx, "a.role_id = $value", bin(r.id.as_bytes()))?
                        .into_iter()
                        .filter(|a| a.provenance.as_ref().is_some_and(|p| p.ceiling.is_some()));
                for a in under_ceiling {
                    if !bounded.contains(&a.id) {
                        return Err(SidError::Fenced(
                            "an assignment under an approved ceiling appeared since the check"
                                .into(),
                        ));
                    }
                }
            }
            if !update_role(tx, &r)? {
                return Ok(Decision::Abandon(false));
            }
            finalize(tx, &format!("role:{}", r.id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn delete_role(&self, role_id: RoleId, ctx: MutationContext) -> SidResult<()> {
        self.mutate(format!("role:{role_id}"), ctx, move |tx| {
            if role_id == Role::installation_administrator().id && administrator_exists(tx, None)? {
                return Err(crate::administrator_role_assigned());
            }
            delete_role_records(tx, role_id)
        })
        .await
    }

    pub(super) async fn list_roles(&self, project: ProjectId) -> SidResult<Vec<Role>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (r:SidRole) WHERE r.project_id = $id RETURN {ROLE}"),
                Params::default().with("id", bin(project.as_bytes())),
            )?;
            rows.iter().map(role).collect()
        })
        .await
    }

    // === Groups ===

    pub(super) async fn get_group(&self, group_id: GroupId) -> SidResult<Option<Group>> {
        self.read(move |tx| get_group(tx, group_id)).await
    }

    pub(super) async fn create_group(&self, g: &Group, ctx: MutationContext) -> SidResult<()> {
        let g = g.clone();
        self.mutate(format!("group:{}", g.id), ctx, move |tx| {
            insert_group(tx, &g)
        })
        .await
    }

    pub(super) async fn set_group_description(
        &self,
        group_id: GroupId,
        description: Option<&str>,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let description = description.map(str::to_owned);
        self.transaction(move |tx| {
            let rows = tx.run(
                &format!(
                    "MATCH (g:SidGroup) WHERE g.id = $id
                     SET g.description = $description, g.updated_at = $now
                     RETURN {GROUP}"
                ),
                Params::default()
                    .with("id", bin(group_id.as_bytes()))
                    .with("description", opt_text(description.as_deref()))
                    .with("now", time(Timestamp::now())),
            )?;
            let Some(row) = rows.first() else {
                return Ok(Decision::Abandon(false));
            };
            let mut ctx = ctx.clone();
            ctx.record_effect(&group(row)?)?;
            finalize(tx, &format!("group:{group_id}"), ctx)?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn delete_group(
        &self,
        group_id: GroupId,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.mutate(format!("group:{group_id}"), ctx, move |tx| {
            delete_group_records(tx, group_id)
        })
        .await
    }

    pub(super) async fn list_groups(&self, project: ProjectId) -> SidResult<Vec<Group>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (g:SidGroup) WHERE g.project_id = $id RETURN {GROUP}"),
                Params::default().with("id", bin(project.as_bytes())),
            )?;
            rows.iter().map(group).collect()
        })
        .await
    }

    pub(super) async fn add_to_group(
        &self,
        m: &GroupMember,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let m = m.clone();
        self.mutate(format!("group:{}", m.group_id), ctx, move |tx| {
            add_member(tx, &m, None)
        })
        .await
    }

    pub(super) async fn remove_from_group(
        &self,
        group_id: GroupId,
        profile: ProfileId,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.mutate(format!("group:{group_id}"), ctx, move |tx| {
            remove_member(tx, group_id, profile, None)
        })
        .await
    }

    pub(super) async fn list_group_members(
        &self,
        group_id: GroupId,
    ) -> SidResult<Vec<GroupMember>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (m:SidGroupMember) WHERE m.group_id = $id RETURN {MEMBER}"),
                Params::default().with("id", bin(group_id.as_bytes())),
            )?;
            rows.iter().map(member).collect()
        })
        .await
    }

    pub(super) async fn list_groups_for_profile(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<Group>> {
        self.read(move |tx| {
            let mut groups = Vec::new();
            for m in memberships(tx, profile)? {
                groups.extend(get_group(tx, m.group_id)?);
            }
            Ok(groups)
        })
        .await
    }

    pub(super) async fn list_group_assignments(
        &self,
        of: sid_core::models::AssignmentsOf,
    ) -> SidResult<Vec<sid_core::models::GroupAssignment>> {
        use sid_core::models::AssignmentsOf;
        self.read(move |tx| {
            let (filter, value) = match of {
                AssignmentsOf::Group(group) => ("o.group_id = $value", bin(group.as_bytes())),
                AssignmentsOf::Profile(profile) => {
                    ("o.profile_id = $value", bin(profile.as_bytes()))
                }
            };
            let rows = tx.run(
                &format!(
                    "MATCH (o:SidGroupOrigin) WHERE {filter}
                     RETURN o.group_id AS group_id, o.profile_id AS profile_id,
                        o.added_at AS added_at, o.connector_id AS connector_id,
                        o.local AS local"
                ),
                Params::default().with("value", value),
            )?;
            let mut assignments = Vec::with_capacity(rows.len());
            for row in &rows {
                assignments.push(sid_core::models::GroupAssignment {
                    member: member(row)?,
                    source: if super::get_bool(row, "local")? {
                        None
                    } else {
                        Some(id(
                            row,
                            "connector_id",
                            sid_core::models::ProvisioningConnectorId::from_slice,
                        )?)
                    },
                });
            }
            // One order on every engine: by member, then by origin.
            assignments.sort_by_key(|a| {
                (
                    a.member.group_id,
                    a.member.profile_id,
                    a.source.map(|c| c.into_uuid()),
                )
            });
            Ok(assignments)
        })
        .await
    }

    // === Role assignments ===

    pub(super) async fn create_role_assignment(
        &self,
        a: &RoleAssignment,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let a = a.clone();
        self.mutate(format!("role_assignment:{}", a.id), ctx, move |tx| {
            insert_assignment(tx, &a, None)
        })
        .await
    }

    pub(super) async fn import_role_assignment(
        &self,
        a: &RoleAssignment,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let a = a.clone();
        self.transaction(move |tx| {
            if let Some(held) = get_assignment(tx, a.id)? {
                return crate::transfer_repeat(&held, &a, "role assignment").map(Decision::Abandon);
            }
            store_assignment(tx, &a, None, ConnectorRevision::AsRecorded)?;
            finalize(tx, &format!("role_assignment:{}", a.id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn create_role_assignment_fenced(
        &self,
        a: &RoleAssignment,
        fence: &AssignmentFence,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let (a, fence) = (a.clone(), fence.clone());
        self.mutate(format!("role_assignment:{}", a.id), ctx, move |tx| {
            check_assignment_fence(tx, &fence)?;
            insert_assignment(tx, &a, None)
        })
        .await
    }

    pub(super) async fn get_role_assignment(
        &self,
        assignment_id: RoleAssignmentId,
    ) -> SidResult<Option<RoleAssignment>> {
        self.read(move |tx| get_assignment(tx, assignment_id)).await
    }

    pub(super) async fn delete_role_assignment(
        &self,
        assignment_id: RoleAssignmentId,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.mutate(format!("role_assignment:{assignment_id}"), ctx, move |tx| {
            keep_last_administrator(tx, assignment_id)?;
            delete_assignment(tx, assignment_id).map(|_| ())
        })
        .await
    }

    pub(super) async fn delete_role_assignment_fenced(
        &self,
        assignment_id: RoleAssignmentId,
        fence: &AssignmentFence,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let fence = fence.clone();
        self.transaction(move |tx| {
            check_assignment_fence(tx, &fence)?;
            keep_last_administrator(tx, assignment_id)?;
            if delete_assignment(tx, assignment_id)?.is_none() {
                return Ok(Decision::Abandon(false));
            }
            finalize(tx, &format!("role_assignment:{assignment_id}"), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn role_assignment_set(
        &self,
        set: &AssignmentSet,
    ) -> SidResult<(u64, Vec<RoleAssignment>)> {
        let set = set.clone();
        self.read(move |tx| {
            let revision = set_revision(tx, &set)?;
            Ok((revision, set_assignments(tx, &set)?))
        })
        .await
    }

    pub(super) async fn replace_role_assignments(
        &self,
        change: &AssignmentSetChange,
        ctx: MutationContext,
    ) -> SidResult<u64> {
        if let Some((outside, _)) = change.create.iter().find(|(a, _)| !change.set.holds(a)) {
            return Err(SidError::Validation(format!(
                "assignment {} is outside the set it replaces",
                outside.id
            )));
        }
        let change = change.clone();
        self.transaction(move |tx| {
            let set = &change.set;
            // The set's node is written at the end, so a concurrent change
            // of the set conflicts with this one.
            let current = set_revision(tx, set)?;
            if current != change.expected_revision {
                return Err(SidError::AssignmentSetChanged { current });
            }
            let fences = change
                .create
                .iter()
                .map(|(_, f)| f)
                .chain(change.delete.iter().map(|(_, f)| f))
                .chain(&change.hold);
            for fence in fences {
                check_assignment_fence(tx, fence)?;
            }
            let removed: Vec<RoleAssignmentId> = change.delete.iter().map(|(id, _)| *id).collect();
            let administrators = if removed.is_empty() {
                Vec::new()
            } else {
                held_administrator_assignments(tx)?
            };
            for id in &removed {
                // One already gone was removed by a change the caller did not see.
                if !get_assignment(tx, *id)?.is_some_and(|a| set.holds(&a)) {
                    return Err(SidError::AssignmentSetChanged { current });
                }
                delete_assignment(tx, *id)?;
            }
            for (assignment, _) in &change.create {
                insert_assignment(tx, assignment, None)?;
            }
            let removes_administrator = removed
                .iter()
                .any(|r| administrators.iter().any(|(id, _)| *id == r.into_uuid()));
            if removes_administrator {
                let remaining = held_administrator_assignments(tx)?;
                crate::check_administrator_kept(&removed, &administrators, &remaining)?;
            }
            // A concurrent write of the set conflicts with this commit, so
            // the one revision others see after `expected` is the next.
            let next = change.expected_revision.checked_add(1).ok_or_else(|| {
                SidError::InvalidState("assignment set revision exhausted".into())
            })?;
            put_set(tx, set, next)?;
            finalize(tx, &format!("role_assignments:{set}"), ctx.clone())?;
            Ok(Decision::Commit(next))
        })
        .await
    }

    /// The assignments `filter` selects with `value`.
    async fn list_assignments(
        &self,
        filter: &'static str,
        value: Value,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.read(move |tx| assignments_where(tx, filter, value.clone()))
            .await
    }

    pub(super) async fn list_role_assignments_for_profile(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.list_assignments("a.profile_id = $value", bin(profile.as_bytes()))
            .await
    }

    pub(super) async fn list_role_assignments_for_group(
        &self,
        group_id: GroupId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.list_assignments("a.group_id = $value", bin(group_id.as_bytes()))
            .await
    }

    pub(super) async fn list_role_assignments_held_by_profile(
        &self,
        profile: ProfileId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.read(move |tx| {
            let mut held = assignments_where(tx, "a.profile_id = $value", bin(profile.as_bytes()))?;
            for m in memberships(tx, profile)? {
                // A group's assignment withheld from this member is not held by it.
                held.extend(
                    assignments_where(tx, "a.group_id = $value", bin(m.group_id.as_bytes()))?
                        .into_iter()
                        .filter(|a| a.reaches_member(profile)),
                );
            }
            Ok(held)
        })
        .await
    }

    pub(super) async fn list_role_assignments_for_machine_user(
        &self,
        machine: MachineUserId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.list_assignments("a.machine_user_id = $value", bin(machine.as_bytes()))
            .await
    }

    pub(super) async fn list_role_assignments_for_oauth_client(
        &self,
        client_id: &str,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.list_assignments(
            "a.oauth_client_id = $value",
            Value::String(client_id.to_owned()),
        )
        .await
    }

    pub(super) async fn list_role_assignments_for_provisioning_connector(
        &self,
        connector: ProvisioningConnectorId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.list_assignments("a.connector_id = $value", bin(connector.as_bytes()))
            .await
    }

    pub(super) async fn list_role_assignments_for_role(
        &self,
        role_id: RoleId,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.list_assignments("a.role_id = $value", bin(role_id.as_bytes()))
            .await
    }

    pub(super) async fn role_assignments_of_profiles(
        &self,
        role_id: RoleId,
        profiles: &[ProfileId],
    ) -> SidResult<Vec<RoleAssignment>> {
        self.read_for_keys(super::profile::distinct(profiles), move |tx, profiles| {
            let mut rows = tx.run_for_keys(
                &format!(
                    "MATCH (a:SidRoleAssignment) WHERE a.profile_id IN $keys RETURN {ASSIGNMENT}"
                ),
                profiles,
            )?;
            // The role is compared here, so the profile index alone picks
            // the rows and a role many hold is never read whole.
            let role = bin(role_id.as_bytes());
            rows.retain(|row| row.get("role_id") == Some(&role));
            assignments(tx, &rows)
        })
        .await
    }

    pub(super) async fn list_expiring_role_assignments(
        &self,
        within_hours: i64,
    ) -> SidResult<Vec<RoleAssignment>> {
        let cutoff = crate::hours_from_now(within_hours)?;
        self.list_assignments(
            "a.expires_at IS NOT NULL AND a.expires_at <= $value",
            time(cutoff),
        )
        .await
    }

    pub(super) async fn cleanup_expired_role_assignments(
        &self,
        ctx: MutationContext,
    ) -> SidResult<Vec<RoleAssignment>> {
        self.transaction(move |tx| {
            let expired = assignments_where(
                tx,
                "a.expires_at IS NOT NULL AND a.expires_at <= $value",
                time(Timestamp::now()),
            )?;
            for a in &expired {
                delete_assignment(tx, a.id)?;
            }
            let mut ctx = ctx.clone();
            ctx.work
                .extend(expired.iter().map(|a| a.expired_event().relay()));
            if expired.is_empty() && ctx.work.is_empty() && ctx.operation.is_none() {
                return Ok(Decision::Abandon(expired));
            }
            finalize(tx, "role_assignments:cleanup", ctx)?;
            Ok(Decision::Commit(expired))
        })
        .await
    }

    pub(super) async fn admin_exists(&self) -> SidResult<bool> {
        self.read(|tx| administrator_exists(tx, None)).await
    }

    // === Cedar policies ===

    pub(super) async fn get_cedar_policy(
        &self,
        policy_id: CedarPolicyId,
    ) -> SidResult<Option<CedarPolicy>> {
        self.read(move |tx| get_policy(tx, policy_id)).await
    }

    pub(super) async fn create_cedar_policy(
        &self,
        p: &CedarPolicy,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let p = p.clone();
        self.mutate(format!("cedar_policy:{}", p.id), ctx, move |tx| {
            // A project deletes its policies, so it is claimed; a resource is
            // retired with its policies kept, so it is only held.
            let held = match p.scope {
                PolicyScope::Installation => true,
                PolicyScope::Project(project) => {
                    claim(tx, "SidProject", "id", bin(project.as_bytes()))?
                }
                PolicyScope::Resource(resource) => {
                    hold(tx, "SidResource", "id", bin(resource.as_bytes()))?
                }
            };
            if !held {
                return Err(SidError::NotFound(format!("policy scope {:?}", p.scope)));
            }
            if get_policy(tx, p.id)?.is_some() {
                return Err(SidError::Conflict("policy already exists".into()));
            }
            let scope = scope_value(p.scope);
            tx.run(
                "CREATE (c:SidCedarPolicy {id: $id, scope_kind: $scope_kind,
                    project_id: $project_id, resource_id: $resource_id, scope_name: $scope_name,
                    name: $name, description: $description, policy_text: $policy_text,
                    effect: $effect, enabled: $enabled, revision: $revision,
                    created_at: $created_at, updated_at: $updated_at})",
                Params::default()
                    .with("id", bin(p.id.as_bytes()))
                    .with("scope_kind", Value::String(scope_kind(p.scope).into()))
                    .with(
                        "project_id",
                        opt_bin(p.scope.project().as_ref().map(|j| j.as_bytes())),
                    )
                    .with(
                        "resource_id",
                        opt_bin(p.scope.resource().as_ref().map(|r| r.as_bytes())),
                    )
                    .with(
                        "scope_name",
                        key(&[
                            scope_kind(p.scope).as_bytes(),
                            scope.as_ref().map_or(&[][..], |s| &s[..]),
                            p.name.as_bytes(),
                        ])?,
                    )
                    .with("name", Value::String(p.name.clone()))
                    .with("description", opt_text(p.description.as_deref()))
                    .with("policy_text", Value::String(p.policy_text.clone()))
                    .with("effect", Value::String(p.effect.as_str().into()))
                    .with("enabled", Value::Bool(p.enabled))
                    .with("revision", revision(p.revision)?)
                    .with("created_at", time(p.created_at))
                    .with("updated_at", time(p.updated_at)),
            )?;
            Ok(())
        })
        .await
    }

    pub(super) async fn update_cedar_policy(
        &self,
        p: &CedarPolicy,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        let p = p.clone();
        self.transaction(move |tx| {
            let next = p
                .revision
                .checked_add(1)
                .ok_or_else(|| SidError::Validation("policy revision exhausted".into()))?;
            let rows = tx.run(
                "MATCH (c:SidCedarPolicy) WHERE c.id = $id AND c.revision = $revision
                 SET c.description = $description, c.policy_text = $policy_text,
                     c.effect = $effect, c.enabled = $enabled, c.updated_at = $updated_at,
                     c.revision = $next
                 RETURN c.id AS id",
                Params::default()
                    .with("id", bin(p.id.as_bytes()))
                    .with("revision", revision(p.revision)?)
                    .with("description", opt_text(p.description.as_deref()))
                    .with("policy_text", Value::String(p.policy_text.clone()))
                    .with("effect", Value::String(p.effect.as_str().into()))
                    .with("enabled", Value::Bool(p.enabled))
                    .with("updated_at", time(p.updated_at))
                    .with("next", revision(next)?),
            )?;
            if rows.is_empty() {
                return Ok(Decision::Abandon(false));
            }
            finalize(tx, &format!("cedar_policy:{}", p.id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn delete_cedar_policy(
        &self,
        policy_id: CedarPolicyId,
        ctx: MutationContext,
    ) -> SidResult<()> {
        self.mutate(format!("cedar_policy:{policy_id}"), ctx, move |tx| {
            tx.run(
                "MATCH (c:SidCedarPolicy) WHERE c.id = $id DETACH DELETE c",
                Params::default().with("id", bin(policy_id.as_bytes())),
            )?;
            Ok(())
        })
        .await
    }

    pub(super) async fn list_cedar_policies(
        &self,
        scope: PolicyScope,
    ) -> SidResult<Vec<CedarPolicy>> {
        self.read(move |tx| {
            let rows = match scope {
                PolicyScope::Installation => tx.run(
                    &format!(
                        "MATCH (c:SidCedarPolicy) WHERE c.scope_kind = 'installation' RETURN {POLICY}"
                    ),
                    Params::default(),
                )?,
                PolicyScope::Project(project) => tx.run(
                    &format!("MATCH (c:SidCedarPolicy) WHERE c.project_id = $id RETURN {POLICY}"),
                    Params::default().with("id", bin(project.as_bytes())),
                )?,
                PolicyScope::Resource(resource) => tx.run(
                    &format!("MATCH (c:SidCedarPolicy) WHERE c.resource_id = $id RETURN {POLICY}"),
                    Params::default().with("id", bin(resource.as_bytes())),
                )?,
            };
            rows.iter().map(policy).collect()
        })
        .await
    }

    // === Access requests ===

    pub(super) async fn create_access_request(
        &self,
        q: &AccessRequest,
        ctx: MutationContext,
    ) -> SidResult<()> {
        let q = q.clone();
        self.mutate(format!("access_request:{}", q.id), ctx, move |tx| {
            // Both delete the requests they read.
            if !claim(tx, "SidProfile", "id", bin(q.requester_id.as_bytes()))? {
                return Err(SidError::NotFound(format!("profile {}", q.requester_id)));
            }
            if !claim(tx, "SidProject", "id", bin(q.project_id.as_bytes()))? {
                return Err(SidError::NotFound(format!("project {}", q.project_id)));
            }
            let found = tx.run(
                "MATCH (q:SidAccessRequest) WHERE q.id = $id RETURN q.id AS id",
                Params::default().with("id", bin(q.id.as_bytes())),
            )?;
            if !found.is_empty() {
                return Err(SidError::Conflict("access request already exists".into()));
            }
            tx.run(
                "CREATE (q:SidAccessRequest {id: $id, requester_id: $requester_id,
                    project_id: $project_id, role_key: $role_key, justification: $justification,
                    requested_duration_hours: $hours, status: $status, reviewed_by: $reviewed_by,
                    review_comment: $review_comment, created_at: $created_at,
                    reviewed_at: $reviewed_at, expires_at: $expires_at})",
                Params::default()
                    .with("id", bin(q.id.as_bytes()))
                    .with("requester_id", bin(q.requester_id.as_bytes()))
                    .with("project_id", bin(q.project_id.as_bytes()))
                    .with("role_key", Value::String(q.role_key.clone()))
                    .with("justification", opt_text(q.justification.as_deref()))
                    .with(
                        "hours",
                        q.requested_duration_hours
                            .map_or(Value::Null, |h| Value::Int(i64::from(h))),
                    )
                    .with("status", Value::String(q.status.as_str().into()))
                    .with(
                        "reviewed_by",
                        opt_bin(q.reviewed_by.as_ref().map(|p| p.as_bytes())),
                    )
                    .with("review_comment", opt_text(q.review_comment.as_deref()))
                    .with("created_at", time(q.created_at))
                    .with("reviewed_at", opt_time(q.reviewed_at))
                    .with("expires_at", opt_time(q.expires_at)),
            )?;
            Ok(())
        })
        .await
    }

    pub(super) async fn get_access_request(
        &self,
        request_id: AccessRequestId,
    ) -> SidResult<Option<AccessRequest>> {
        self.read(move |tx| {
            let rows = tx.run(
                &format!("MATCH (q:SidAccessRequest) WHERE q.id = $id RETURN {REQUEST}"),
                Params::default().with("id", bin(request_id.as_bytes())),
            )?;
            rows.first().map(request).transpose()
        })
        .await
    }

    pub(super) async fn export_access_requests(&self) -> SidResult<Vec<AccessRequest>> {
        self.read(|tx| {
            let rows = tx.run(
                &format!("MATCH (q:SidAccessRequest) RETURN {REQUEST}"),
                Params::default(),
            )?;
            let all = rows.iter().map(request).collect::<SidResult<Vec<_>>>()?;
            Ok(super::sorted_page(
                all,
                |q| (q.created_at, q.id),
                0,
                u64::MAX,
            ))
        })
        .await
    }

    pub(super) async fn list_pending_access_requests(&self) -> SidResult<Vec<AccessRequest>> {
        self.read(|tx| {
            let rows = tx.run(
                &format!("MATCH (q:SidAccessRequest) WHERE q.status = 'pending' RETURN {REQUEST}"),
                Params::default(),
            )?;
            // The expiry is applied here: CoordiNode drops a row whose OR
            // branch compares a missing property (coordinode#83).
            let now = Timestamp::now();
            let pending = rows
                .iter()
                .map(request)
                .collect::<SidResult<Vec<_>>>()?
                .into_iter()
                .filter(|q| q.expires_at.is_none_or(|t| t > now))
                .collect();
            // Oldest first.
            Ok(super::sorted_page(
                pending,
                |q| (q.created_at, q.id),
                0,
                u64::MAX,
            ))
        })
        .await
    }

    pub(super) async fn decide_access_request(
        &self,
        q: &AccessRequest,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        q.check_plain_decision()?;
        let q = q.clone();
        self.transaction(move |tx| {
            // Already decided: nothing written, nothing audited.
            if !decide(tx, &q)? {
                return Ok(Decision::Abandon(false));
            }
            finalize(tx, &format!("access_request:{}", q.id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }

    pub(super) async fn approve_access_request(
        &self,
        q: &AccessRequest,
        grant: &RoleAssignment,
        ctx: MutationContext,
    ) -> SidResult<bool> {
        q.check_approval(grant)?;
        let (q, grant) = (q.clone(), grant.clone());
        self.transaction(move |tx| {
            if !decide(tx, &q)? {
                return Ok(Decision::Abandon(false));
            }
            // A grant that cannot be stored drops the approval with it.
            insert_assignment(tx, &grant, None)?;
            finalize(tx, &format!("access_request:{}", q.id), ctx.clone())?;
            Ok(Decision::Commit(true))
        })
        .await
    }
}
