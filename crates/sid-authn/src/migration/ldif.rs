// SPDX-License-Identifier: AGPL-3.0-only
//! LDAP/AD LDIF export parser.
//!
//! Parses LDIF (LDAP Data Interchange Format, RFC 2849) files
//! exported from Active Directory, OpenLDAP, FreeIPA, etc.
//! Password hashes vary: SSHA, MD5, bcrypt (FreeIPA), or none (AD uses NTLM).

use super::{ImportedUser, MigrationAdapter, MigrationImportError};
use std::collections::HashMap;

/// LDIF file adapter.
pub struct LdifAdapter;

impl MigrationAdapter for LdifAdapter {
    fn provider_name(&self) -> &'static str {
        "ldif"
    }

    fn parse(&self, data: &[u8]) -> Result<Vec<ImportedUser>, MigrationImportError> {
        let text = std::str::from_utf8(data)
            .map_err(|e| MigrationImportError::InvalidFormat(format!("invalid UTF-8: {}", e)))?;

        let entries = parse_ldif_entries(text);
        let users = entries
            .into_iter()
            .filter(is_user_entry)
            .map(|e| convert_ldif_entry(&e))
            .collect();

        Ok(users)
    }
}

type LdifEntry = HashMap<String, Vec<String>>;

fn parse_ldif_entries(text: &str) -> Vec<LdifEntry> {
    let mut entries = Vec::new();
    let mut current: LdifEntry = HashMap::new();

    for line in text.lines() {
        // Empty line = entry separator
        if line.trim().is_empty() {
            if !current.is_empty() {
                entries.push(std::mem::take(&mut current));
            }
            continue;
        }

        // Comment lines
        if line.starts_with('#') {
            continue;
        }

        // Continuation line (starts with space)
        if line.starts_with(' ') || line.starts_with('\t') {
            // Append to previous attribute's last value
            // (simplified — full LDIF supports base64 continuation)
            continue;
        }

        // attribute: value
        if let Some((attr, value)) = line.split_once(':') {
            let attr = attr.trim().to_lowercase();
            let value = value.trim().to_string();
            current.entry(attr).or_default().push(value);
        }
    }

    // Don't forget last entry
    if !current.is_empty() {
        entries.push(current);
    }

    entries
}

fn is_user_entry(entry: &LdifEntry) -> bool {
    let objectclasses = entry.get("objectclass").cloned().unwrap_or_default();
    let lower: Vec<String> = objectclasses.iter().map(|s| s.to_lowercase()).collect();

    // Common user objectClasses
    lower.contains(&"person".to_string())
        || lower.contains(&"inetorgperson".to_string())
        || lower.contains(&"user".to_string())
        || lower.contains(&"posixaccount".to_string())
}

fn convert_ldif_entry(entry: &LdifEntry) -> ImportedUser {
    let get = |key: &str| -> Option<String> { entry.get(key).and_then(|v| v.first().cloned()) };

    let get_all = |key: &str| -> Vec<String> { entry.get(key).cloned().unwrap_or_default() };

    // Username: uid > sAMAccountName > cn
    let username = get("uid")
        .or_else(|| get("samaccountname"))
        .or_else(|| get("cn"))
        .unwrap_or_default();

    let email = get("mail").unwrap_or_default();

    // DN as external_id
    let external_id = get("dn").unwrap_or_default();

    // Password hash (userPassword attribute, may be prefixed: {SSHA}, {BCRYPT}, etc.)
    let (password_hash, hash_algorithm) = get("userpassword")
        .map(|p| detect_ldap_password(&p))
        .unwrap_or((None, None));

    // Groups from memberOf
    let groups = get_all("memberof")
        .into_iter()
        .filter_map(|dn| extract_cn_from_dn(&dn))
        .collect();

    let mut attributes = HashMap::new();
    if let Some(title) = get("title") {
        attributes.insert("title".to_string(), title);
    }
    if let Some(dept) = get("departmentnumber").or_else(|| get("department")) {
        attributes.insert("department".to_string(), dept);
    }

    ImportedUser {
        username,
        email,
        email_verified: false, // LDAP doesn't track email verification
        display_name: get("displayname").or_else(|| get("cn")),
        first_name: get("givenname"),
        last_name: get("sn"),
        phone: get("telephonenumber").or_else(|| get("mobile")),
        enabled: true, // LDAP account status requires checking userAccountControl (AD)
        password_hash,
        hash_algorithm,
        totp_seed: None,
        roles: Vec::new(),
        groups,
        external_id,
        attributes,
    }
}

fn detect_ldap_password(password: &str) -> (Option<String>, Option<String>) {
    // LDAP passwords are prefixed: {SSHA}base64hash, {BCRYPT}$2b$..., {CRYPT}$hash, etc.
    if let Some(rest) = password.strip_prefix("{SSHA}") {
        (Some(format!("{{SSHA}}{}", rest)), Some("ssha".to_string()))
    } else if let Some(rest) = password.strip_prefix("{SHA}") {
        (Some(format!("{{SHA}}{}", rest)), Some("sha".to_string()))
    } else if let Some(rest) = password.strip_prefix("{BCRYPT}") {
        (Some(rest.to_string()), Some("bcrypt".to_string()))
    } else if let Some(rest) = password.strip_prefix("{CRYPT}") {
        let algo = if rest.starts_with("$2") {
            "bcrypt"
        } else if rest.starts_with("$6$") {
            "sha-512-crypt"
        } else if rest.starts_with("$5$") {
            "sha-256-crypt"
        } else {
            "crypt"
        };
        (Some(rest.to_string()), Some(algo.to_string()))
    } else if password.starts_with("$2") {
        (Some(password.to_string()), Some("bcrypt".to_string()))
    } else if password.starts_with("$argon2") {
        (Some(password.to_string()), Some("argon2id".to_string()))
    } else {
        (None, None) // Unrecognized format (possibly base64 or AD NTLM)
    }
}

fn extract_cn_from_dn(dn: &str) -> Option<String> {
    // "cn=GroupName,ou=Groups,dc=example,dc=com" → "GroupName"
    for part in dn.split(',') {
        let part = part.trim();
        if let Some(cn) = part
            .strip_prefix("cn=")
            .or_else(|| part.strip_prefix("CN="))
        {
            return Some(cn.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests;
