// SPDX-License-Identifier: AGPL-3.0-only
//! A query over the installation's user directory, as a SCIM service provider
//! answers `GET /Users` (RFC 7644 §3.4.2): a filter applied by storage before
//! pagination, the total of the whole matching set, and one page of users
//! read in batches.

use crate::models::{
    Organization, Principal, Profile, ProfileEmail, ProfileMetadata, ProfilePhone,
};

/// How the logins of the installation's directory are spelled: the one place
/// a SCIM `userName` becomes a login and a login a `userName`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryLogins {
    /// Qualified by the organization's proven domain: `{userName}#{domain}`.
    Qualified { domain: String },
    /// Local to the installation, whose organization has proved no domain:
    /// the `userName` itself. No address stands in for the missing domain.
    Local,
}

impl DirectoryLogins {
    /// The spelling `org`'s directory uses.
    pub fn of(org: &Organization) -> Self {
        match &org.canonical_domain {
            Some(domain) => Self::Qualified {
                domain: domain.clone(),
            },
            None => Self::Local,
        }
    }

    /// The login of `user_name`. None for a local name containing `#`: it
    /// would read as a login qualified by a domain nobody proved here.
    pub fn login(&self, user_name: &str) -> Option<String> {
        match self {
            Self::Qualified { domain } => Some(format!("{user_name}#{domain}")),
            Self::Local => (!user_name.contains('#')).then(|| user_name.to_owned()),
        }
    }

    /// The `userName` the username principal `login` shows, when it is a
    /// login of this directory.
    pub fn user_name<'a>(&self, login: &'a str) -> Option<&'a str> {
        match self {
            Self::Qualified { domain } => login.strip_suffix(domain.as_str())?.strip_suffix('#'),
            Self::Local => (!login.contains('#')).then_some(login),
        }
        .filter(|name| !name.is_empty())
    }

    /// The proven domain, if any.
    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Qualified { domain } => Some(domain),
            Self::Local => None,
        }
    }
}

/// An attribute a directory filter compares, with the SCIM attribute it
/// stands for (RFC 7643 §4.1, enterprise extension §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryAttribute {
    /// `userName`: the name a directory login shows ([`DirectoryLogins`]).
    UserName,
    /// `displayName`: the formatted name.
    DisplayName,
    /// `name.givenName`.
    GivenName,
    /// `name.familyName`.
    FamilyName,
    /// `name.formatted`: present only with a given or family name.
    FormattedName,
    /// `externalId`: the source's own identifier, compared case-exactly.
    ExternalId,
    /// `title`.
    Title,
    /// `department` (enterprise extension).
    Department,
    /// `active`: compared with `true` or `false` only.
    Active,
    /// `emails.value`: multi-valued.
    Email,
    /// `phoneNumbers.value`: multi-valued.
    Phone,
}

impl DirectoryAttribute {
    /// Whether values compare case-exactly. RFC 7643 §4.1.1 marks
    /// `externalId` `caseExact: true`; every other attribute here `false`.
    pub fn case_exact(self) -> bool {
        matches!(self, Self::ExternalId)
    }

    /// Whether the attribute holds several values, matched when any does
    /// (RFC 7644 §3.4.2.2).
    pub fn multi_valued(self) -> bool {
        matches!(self, Self::Email | Self::Phone)
    }
}

/// A comparison operator (RFC 7644 §3.4.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryOperator {
    Eq,
    Ne,
    Contains,
    StartsWith,
    EndsWith,
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
}

/// A directory filter. A comparison of an attribute without a value matches
/// nothing; a multi-valued attribute matches when any of its values does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryFilter {
    Compare {
        attribute: DirectoryAttribute,
        operator: DirectoryOperator,
        value: String,
    },
    /// `pr`: the attribute has a non-empty value.
    Present(DirectoryAttribute),
    And(Box<DirectoryFilter>, Box<DirectoryFilter>),
    Or(Box<DirectoryFilter>, Box<DirectoryFilter>),
    Not(Box<DirectoryFilter>),
}

/// One page of the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryQuery {
    /// How the directory's logins are spelled.
    pub logins: DirectoryLogins,
    pub filter: Option<DirectoryFilter>,
    /// The provisioning source asking. `externalId` is a source's own
    /// identifier of a resource: the page carries, and a filter on it
    /// compares, only this source's. With no source asking, no resource has
    /// an `externalId`.
    pub source: Option<super::ProvisioningConnectorId>,
    /// Matching users skipped before the page (`startIndex - 1`).
    pub offset: u64,
    /// Users in the page at most; 0 asks only for the total.
    pub limit: u64,
}

/// A user of the directory with what its SCIM resource is built from.
#[derive(Debug, Clone)]
pub struct DirectoryUser {
    /// The resource's identifier: the SCIM `id`.
    pub id: super::DirectoryUserId,
    /// The asking source's own identifier of the resource, if it has one.
    pub external_id: Option<String>,
    /// Whether the user is active: SCIM `active`
    /// ([`super::DirectoryResource::shows_active`]).
    pub active: bool,
    pub profile: Profile,
    pub principals: Vec<Principal>,
    pub emails: Vec<ProfileEmail>,
    /// The phone contacts: what each phone number's SCIM `type` is read from.
    pub phones: Vec<ProfilePhone>,
    pub metadata: Vec<ProfileMetadata>,
}

/// The answer to a [`DirectoryQuery`].
#[derive(Debug, Clone)]
pub struct DirectoryPage {
    /// Users matching the filter in the whole directory, not only the page.
    pub total: u64,
    pub users: Vec<DirectoryUser>,
}

/// Metadata keys a directory user's SCIM attributes are read from.
pub mod metadata_keys {
    /// `department`.
    pub const DEPARTMENT: &str = "department";
    /// `title`.
    pub const TITLE: &str = "title";
}
