// SPDX-License-Identifier: AGPL-3.0-only
//! The user directory filter as SQL: the condition both SQL engines apply to
//! `profiles p` before pagination. Every value is a bound parameter; only
//! fixed column names, metadata keys and status literals are written into the
//! statement. The page's assembly is every backend's.

#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
use sid_core::models::{
    DirectoryAttribute as Attr, DirectoryFilter, DirectoryLogins, DirectoryOperator as Op,
    DirectoryQuery, directory_query::metadata_keys,
};
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
use sid_core::{Error as SidError, Result as SidResult};

/// The SQL dialect a condition is written for.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Dialect {
    #[cfg(feature = "storage-pg")]
    Postgres,
    #[cfg(feature = "storage-sqlite")]
    Sqlite,
}

/// A compiled condition and the text values bound to its placeholders, in
/// order.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
#[derive(Debug)]
pub(crate) struct Condition {
    pub sql: String,
    pub binds: Vec<String>,
}

/// The condition selecting the directory's users matching `query.filter`:
/// retired profiles (closed, purged) are never part of the directory.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
pub(crate) fn condition(dialect: Dialect, query: &DirectoryQuery) -> SidResult<Condition> {
    let mut out = Writer {
        dialect,
        // A user is served while its directory resource is live: a deleted
        // resource is in no query (RFC 7644 3.6).
        sql: String::from(
            "p.status NOT IN ('closed', 'purged') AND p.id IN \
             (SELECT d.profile_id FROM directory_users d WHERE d.deleted_at IS NULL)",
        ),
        binds: Vec::new(),
        logins: query.logins.clone(),
        source: query
            .source
            .map(|connector| connector.into_uuid().simple().to_string()),
    };
    if let Some(filter) = &query.filter {
        out.sql.push_str(" AND (");
        out.filter(filter)?;
        out.sql.push(')');
    }
    Ok(Condition {
        sql: out.sql,
        binds: out.binds,
    })
}

/// Whose a stored group assignment is: the nil UUID stands for one made
/// locally, anything else is the inbound connector that made it.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
pub(crate) fn assignment_source(
    connector: uuid::Uuid,
) -> SidResult<Option<sid_core::models::ProvisioningConnectorId>> {
    if connector.is_nil() {
        return Ok(None);
    }
    sid_core::models::ProvisioningConnectorId::from_slice(connector.as_bytes())
        .map(Some)
        .map_err(|e| SidError::Storage(format!("group assignment origin: {e}")))
}

/// The page's users in their order, each with its live resource and its own
/// principals, emails and metadata from the batch reads. A profile whose
/// resource is not among `resources` is a storage fault: the page was
/// selected by its live resource in the same snapshot.
pub(crate) fn assemble(
    profiles: Vec<sid_core::models::Profile>,
    resources: Vec<sid_core::models::DirectoryResource>,
    // The asking source's correlations with those resources.
    sources: Vec<sid_core::models::DirectorySource>,
    principals: Vec<sid_core::models::Principal>,
    emails: Vec<sid_core::models::ProfileEmail>,
    phones: Vec<sid_core::models::ProfilePhone>,
    metadata: Vec<sid_core::models::ProfileMetadata>,
) -> sid_core::Result<Vec<sid_core::models::DirectoryUser>> {
    use std::collections::HashMap;
    let resource_of: HashMap<_, _> = resources
        .into_iter()
        .filter(|r| r.is_live())
        .map(|r| (r.profile_id, r))
        .collect();
    let mut external_id_of: HashMap<_, _> = sources
        .into_iter()
        .filter(|s| !s.retired)
        .filter_map(|s| s.external_id.map(|id| (s.resource, id)))
        .collect();
    let mut principals_of: HashMap<_, Vec<_>> = HashMap::new();
    for principal in principals {
        principals_of
            .entry(principal.profile_id)
            .or_default()
            .push(principal);
    }
    let mut emails_of: HashMap<_, Vec<_>> = HashMap::new();
    for email in emails {
        emails_of.entry(email.profile_id).or_default().push(email);
    }
    let mut phones_of: HashMap<_, Vec<_>> = HashMap::new();
    for phone in phones {
        phones_of.entry(phone.profile_id).or_default().push(phone);
    }
    let mut metadata_of: HashMap<_, Vec<_>> = HashMap::new();
    for entry in metadata {
        metadata_of.entry(entry.profile_id).or_default().push(entry);
    }
    profiles
        .into_iter()
        .map(|profile| {
            let resource = *resource_of.get(&profile.id).ok_or_else(|| {
                sid_core::Error::Storage(format!(
                    "directory user of profile {} has no live resource",
                    profile.id
                ))
            })?;
            let id = resource.id;
            Ok(sid_core::models::DirectoryUser {
                id,
                external_id: external_id_of.remove(&id),
                active: resource.shows_active(&profile),
                principals: principals_of.remove(&profile.id).unwrap_or_default(),
                emails: emails_of.remove(&profile.id).unwrap_or_default(),
                phones: phones_of.remove(&profile.id).unwrap_or_default(),
                metadata: metadata_of.remove(&profile.id).unwrap_or_default(),
                profile,
            })
        })
        .collect()
}

/// Placeholder `n` (from 1) of a text value.
#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
pub(crate) fn placeholder(dialect: Dialect, n: usize) -> String {
    match dialect {
        // Typed, so functions overloaded on several types resolve.
        #[cfg(feature = "storage-pg")]
        Dialect::Postgres => format!("${n}::text"),
        #[cfg(feature = "storage-sqlite")]
        Dialect::Sqlite => format!("?{n}"),
    }
}

#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
struct Writer {
    dialect: Dialect,
    sql: String,
    binds: Vec<String>,
    /// How the directory's logins are spelled.
    logins: DirectoryLogins,
    /// The asking provisioning source, as 32 hex digits: `externalId` is
    /// that source's own identifier of a resource.
    source: Option<String>,
}

#[cfg(any(feature = "storage-pg", feature = "storage-sqlite"))]
impl Writer {
    /// A numbered placeholder bound to `value`: it may appear several times
    /// in the statement (a userName column is used in more than one place).
    fn bind(&mut self, value: String) -> String {
        self.binds.push(value);
        placeholder(self.dialect, self.binds.len())
    }

    fn filter(&mut self, filter: &DirectoryFilter) -> SidResult<()> {
        match filter {
            DirectoryFilter::And(a, b) | DirectoryFilter::Or(a, b) => {
                let joint = if matches!(filter, DirectoryFilter::And(..)) {
                    " AND "
                } else {
                    " OR "
                };
                self.sql.push('(');
                self.filter(a)?;
                self.sql.push_str(joint);
                self.filter(b)?;
                self.sql.push(')');
            }
            DirectoryFilter::Not(inner) => {
                self.sql.push_str("NOT (");
                self.filter(inner)?;
                self.sql.push(')');
            }
            DirectoryFilter::Present(attr) => self.present(*attr),
            DirectoryFilter::Compare {
                attribute,
                operator,
                value,
            } => self.compare(*attribute, *operator, value)?,
        }
        Ok(())
    }

    /// `pr`: a non-empty value.
    fn present(&mut self, attr: Attr) {
        match attr {
            Attr::Active => self.sql.push_str("TRUE"),
            Attr::UserName | Attr::Email | Attr::Phone => {
                let (source, owner, value) = self.values_of(attr);
                self.sql.push_str(&format!(
                    "p.id IN (SELECT {owner} FROM {source} AND {value} <> '')"
                ));
            }
            _ => {
                let value = self.single(attr);
                self.sql.push_str(&format!("{value} IS NOT NULL"));
            }
        }
    }

    fn compare(&mut self, attr: Attr, op: Op, value: &str) -> SidResult<()> {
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
                // `DirectoryResource::shows_active`: a relationship
                // (`DirectoryTarget::of`: a record that is not a local
                // account) shows its own state; a managed account is active
                // while in use or waiting for its user
                // (`ProfileStatus::is_in_use`).
                const ACTIVE: &str = "(CASE WHEN p.profile_type = 'federated' THEN p.id IN \
                     (SELECT d.profile_id FROM directory_users d \
                      WHERE d.deleted_at IS NULL AND d.active) \
                     ELSE p.status IN ('active', 'provisioned') END)";
                if !wanted {
                    self.sql.push_str("NOT ");
                }
                self.sql.push_str(ACTIVE);
            }
            Attr::UserName | Attr::Email | Attr::Phone => {
                // A semi-join by `IN`, not a correlated `EXISTS`: SQLite
                // rewrites that `EXISTS` into a join and counted OFFSET over
                // the joined rows, so a user with two matching emails moved
                // the page.
                let (source, owner, column) = self.values_of(attr);
                let matches = self.comparison(&column, op, value, attr.case_exact());
                #[cfg(feature = "storage-pg")]
                let indexed = self.indexed_login(attr, op, value);
                #[cfg(not(feature = "storage-pg"))]
                let indexed = "";
                self.sql.push_str(&format!(
                    "p.id IN (SELECT {owner} FROM {source} AND {column} <> '' AND {matches}{indexed})"
                ));
            }
            _ => {
                let column = self.single(attr);
                let matches = self.comparison(&column, op, value, attr.case_exact());
                // A missing value matches no comparison, under `not` too.
                self.sql.push_str(&format!("coalesce({matches}, FALSE)"));
            }
        }
        Ok(())
    }

    /// For a PostgreSQL `userName eq`, the same match on the whole login, so
    /// the login index (principal_type, folded value) finds it without a
    /// scan; otherwise nothing. A local login is compared whole already.
    /// SQLite has no such index: it folds with `sid_fold`, which an index
    /// would need on every connection that writes the file.
    #[cfg(feature = "storage-pg")]
    fn indexed_login(&mut self, attr: Attr, op: Op, value: &str) -> String {
        match (self.dialect, attr, op, &self.logins) {
            (Dialect::Postgres, Attr::UserName, Op::Eq, DirectoryLogins::Qualified { domain }) => {
                let login = format!("{value}#{domain}");
                let login = self.bind(login);
                format!(" AND {} = {}", self.fold("pr.value"), self.fold(&login))
            }
            _ => String::new(),
        }
    }

    /// `expr` in Unicode lower case, whatever locale the database was created
    /// with: PostgreSQL's `lower()` under the built-in `pg_c_utf8` collation
    /// (under a `C` locale plain `lower()` folds ASCII only), SQLite's
    /// `sid_fold` (its built-in `lower()` always folds ASCII only).
    fn fold(&self, expr: &str) -> String {
        match self.dialect {
            #[cfg(feature = "storage-pg")]
            Dialect::Postgres => format!("lower(({expr}) COLLATE pg_c_utf8)"),
            #[cfg(feature = "storage-sqlite")]
            Dialect::Sqlite => format!("sid_fold({expr})"),
        }
    }

    /// `column op value`, with case folded unless the attribute is case-exact
    /// (RFC 7644 §3.4.2.2).
    fn comparison(&mut self, column: &str, op: Op, value: &str, case_exact: bool) -> String {
        // Ordering compares code points, the same on both engines.
        let (contains, collate) = match self.dialect {
            #[cfg(feature = "storage-pg")]
            Dialect::Postgres => ("strpos", " COLLATE \"C\""),
            #[cfg(feature = "storage-sqlite")]
            Dialect::Sqlite => ("instr", ""),
        };
        let value = self.bind(value.to_string());
        let (a, b) = if case_exact {
            (column.to_string(), value)
        } else {
            (self.fold(column), self.fold(&value))
        };
        match op {
            Op::Eq => format!("{a} = {b}"),
            Op::Ne => format!("{a} <> {b}"),
            Op::Contains => format!("{contains}({a}, {b}) > 0"),
            Op::StartsWith => format!("substr({a}, 1, length({b})) = {b}"),
            Op::EndsWith => format!(
                "length({a}) >= length({b}) AND substr({a}, length({a}) - length({b}) + 1) = {b}"
            ),
            // On both sides: a folded value carries the folding collation.
            Op::Greater => format!("({a}){collate} > ({b}){collate}"),
            Op::GreaterOrEqual => format!("({a}){collate} >= ({b}){collate}"),
            Op::Less => format!("({a}){collate} < ({b}){collate}"),
            Op::LessOrEqual => format!("({a}){collate} <= ({b}){collate}"),
        }
    }

    /// The value of a single-valued attribute of `p`, NULL when empty.
    fn single(&mut self, attr: Attr) -> String {
        let display = "nullif(concat_ws(' ', nullif(p.honorific_prefix, ''), nullif(p.given_name, ''), \
             nullif(p.middle_name, ''), nullif(p.family_name, ''), nullif(p.honorific_suffix, '')), '')";
        match attr {
            Attr::GivenName => "nullif(p.given_name, '')".into(),
            Attr::FamilyName => "nullif(p.family_name, '')".into(),
            Attr::DisplayName => display.into(),
            Attr::FormattedName => format!(
                "CASE WHEN coalesce(p.given_name, '') <> '' OR coalesce(p.family_name, '') <> '' \
                 THEN {display} END"
            ),
            Attr::ExternalId => self.external_id(),
            Attr::Title => self.metadata(metadata_keys::TITLE),
            Attr::Department => self.metadata(metadata_keys::DEPARTMENT),
            Attr::Active | Attr::UserName | Attr::Email | Attr::Phone => {
                unreachable!("{attr:?} is not compared as a single value")
            }
        }
    }

    /// The asking source's own identifier of `p`'s live resource, NULL when
    /// it has none or no source asks: another source's identifier is never
    /// compared (RFC 7643 3.1, `externalId` is the provisioning client's).
    fn external_id(&mut self) -> String {
        let Some(source) = self.source.clone() else {
            return "NULL".into();
        };
        let asked = self.bind(source);
        let connector = match self.dialect {
            #[cfg(feature = "storage-pg")]
            Dialect::Postgres => format!("({asked})::uuid"),
            #[cfg(feature = "storage-sqlite")]
            Dialect::Sqlite => format!("unhex({asked})"),
        };
        format!(
            "(SELECT s.external_id FROM directory_user_sources s \
             JOIN directory_users d ON d.id = s.resource_id \
             WHERE d.profile_id = p.id AND d.deleted_at IS NULL \
             AND NOT s.retired AND s.connector_id = {connector})"
        )
    }

    /// The string value of metadata `key` of `p`, NULL when absent, empty or
    /// not a string.
    fn metadata(&self, key: &'static str) -> String {
        match self.dialect {
            #[cfg(feature = "storage-pg")]
            Dialect::Postgres => format!(
                "nullif((SELECT m.value #>> '{{}}' FROM profile_metadata m \
                 WHERE m.profile_id = p.id AND m.key = '{key}' \
                 AND jsonb_typeof(m.value) = 'string'), '')"
            ),
            #[cfg(feature = "storage-sqlite")]
            Dialect::Sqlite => format!(
                "nullif((SELECT json_extract(m.value, '$') FROM profile_metadata m \
                 WHERE m.profile_id = p.id AND m.key = '{key}' \
                 AND json_type(m.value) = 'text'), '')"
            ),
        }
    }

    /// The rows holding the values of a row-backed attribute (up to their
    /// `WHERE`, ready for more conditions), the column naming the profile a
    /// row belongs to, and the value column.
    fn values_of(&mut self, attr: Attr) -> (String, &'static str, String) {
        let bound = |kind: &str| {
            format!(
                "principals pr JOIN principal_bindings pb ON pb.principal_id = pr.id \
                 WHERE pr.principal_type = '{kind}'"
            )
        };
        match attr {
            Attr::Email => (
                "profile_emails e WHERE TRUE".into(),
                "e.profile_id",
                "e.email".into(),
            ),
            // The numbers served (`ProfilePhone::served`): each phone
            // contact, in the spelling of the phone login made of it when it
            // has no extension, else `+` and its digits with the extension.
            // `spelled_number` in SQL:
            // an optional `tel:`, the separators dropped, the leading `+`
            // dropped, compared with the contact's digits as text.
            Attr::Phone => {
                const DIGITS: &str = "ltrim(replace(replace(replace(replace(replace(\
                     CASE WHEN substr(pr.value, 1, 4) = 'tel:' THEN substr(pr.value, 5) \
                     ELSE pr.value END, '-', ''), '.', ''), '(', ''), ')', ''), ' ', ''), '+')";
                (
                    format!(
                        "(SELECT ph.profile_id AS profile_id, coalesce(\
                         (SELECT min(pr.value) FROM principals pr \
                          JOIN principal_bindings pb ON pb.principal_id = pr.id \
                          WHERE pb.profile_id = ph.profile_id AND pr.principal_type = 'phone' \
                          AND ph.extension IS NULL \
                          AND {DIGITS} = CAST(ph.e164 AS TEXT)), \
                         '+' || CAST(ph.e164 AS TEXT) \
                         || coalesce(';ext=' || CAST(ph.extension AS TEXT), '')) AS number \
                         FROM profile_phones ph) pv WHERE TRUE"
                    ),
                    "pv.profile_id",
                    "pv.number".into(),
                )
            }
            // `DirectoryLogins::user_name` in SQL.
            Attr::UserName => match self.logins.domain().map(|domain| format!("#{domain}")) {
                Some(suffix) => {
                    let suffix = self.bind(suffix);
                    (
                        format!(
                            "{} AND length(pr.value) > length({suffix}) \
                             AND substr(pr.value, length(pr.value) - length({suffix}) + 1) = {suffix}",
                            bound("username")
                        ),
                        "pb.profile_id",
                        format!("substr(pr.value, 1, length(pr.value) - length({suffix}))"),
                    )
                }
                None => (
                    format!("{} AND pr.value NOT LIKE '%#%'", bound("username")),
                    "pb.profile_id",
                    "pr.value".into(),
                ),
            },
            _ => unreachable!("{attr:?} is a single value"),
        }
    }
}
