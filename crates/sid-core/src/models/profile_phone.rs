// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-valued phone contact for a Profile.
//!
//! Replaces scalar `Profile.phone` / `Profile.phone_verified` with a 1:N table.
//! Phone number stored as BIGINT e164 (digits only, no `+`).
//! Extension stored as INTEGER (digits only).

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Principal, PrincipalType, ProfileId};

/// Unique identifier for a profile phone entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProfilePhoneId(pub Uuid);

impl core::fmt::Display for ProfilePhoneId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl ProfilePhoneId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for ProfilePhoneId {
    fn default() -> Self {
        Self::new()
    }
}

/// A phone number associated with a profile.
///
/// E.164 number stored as digits (BIGINT), formatted with `+` prefix at display/serialization time.
/// Extension stored separately from the main number (RFC 3966 `;ext=N`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePhone {
    pub id: ProfilePhoneId,
    pub profile_id: ProfileId,

    /// E.164 number as digits only (no `+`). Example: `380501234567`.
    pub e164: u64,

    /// Phone extension (RFC 3966). Example: `5678`. Stored separately for clean indexing.
    pub extension: Option<u32>,

    /// Label from predefined set or custom.
    pub label: PhoneLabel,

    /// User-defined label text. Only used when `label == PhoneLabel::Custom`.
    pub custom_label: Option<String>,

    /// At most one phone per profile can be primary.
    /// Primary phone is used for OIDC `phone_number` claim.
    pub is_primary: bool,

    /// Phone accepts SMS delivery. Verifiable through OTP.
    pub can_receive_sms: bool,

    /// Phone accepts fax delivery. User declaration (not verifiable).
    pub can_receive_fax: bool,

    /// Phone accepts voice calls. User declaration.
    pub can_receive_voice: bool,

    /// Whether phone ownership has been verified (e.g., SMS OTP).
    pub verified: bool,

    /// When verification was last confirmed.
    pub verified_at: Option<Timestamp>,

    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// The owner's edit of a phone's settings: each field given replaces the
/// stored one. The number, its verification and the primary flag are not
/// settings and never change here.
#[derive(Debug, Clone, Default)]
pub struct PhoneSettings {
    pub label: Option<PhoneLabel>,
    /// `Some(None)` clears the custom label.
    pub custom_label: Option<Option<String>>,
    pub can_receive_sms: Option<bool>,
    pub can_receive_fax: Option<bool>,
    pub can_receive_voice: Option<bool>,
}

impl PhoneSettings {
    /// Write the settings given onto `phone`, as the store writes them.
    pub fn apply_to(&self, phone: &mut ProfilePhone) {
        if let Some(label) = &self.label {
            phone.label = label.clone();
        }
        if let Some(custom_label) = &self.custom_label {
            phone.custom_label = custom_label.clone();
        }
        if let Some(sms) = self.can_receive_sms {
            phone.can_receive_sms = sms;
        }
        if let Some(fax) = self.can_receive_fax {
            phone.can_receive_fax = fax;
        }
        if let Some(voice) = self.can_receive_voice {
            phone.can_receive_voice = voice;
        }
    }
}

impl ProfilePhone {
    /// Format the phone number for OIDC `phone_number` claim (E.164 with optional extension).
    ///
    /// Returns `+{e164}` or `+{e164};ext={extension}` per RFC 3966.
    pub fn formatted_e164(&self) -> String {
        match self.extension {
            Some(ext) => format!("+{};ext={}", self.e164, ext),
            None => format!("+{}", self.e164),
        }
    }

    /// The number as a directory serves it and a directory filter compares
    /// it: in the spelling of the phone login made of it among `principals`,
    /// the account's own; a number no login is made of as
    /// [`formatted_e164`](Self::formatted_e164), and so is a number with an
    /// extension: a login names the number alone. Of several logins made of
    /// the one number, the first spelling in code point order, so every
    /// reader names the same. The SQL directory query states the same rule
    /// (`sid-storage`, `directory_query`), held to this one by the directory
    /// query conformance scenarios.
    pub fn served<'a>(&self, principals: impl IntoIterator<Item = &'a Principal>) -> String {
        if self.extension.is_some() {
            return self.formatted_e164();
        }
        principals
            .into_iter()
            .filter(|p| {
                p.principal_type == PrincipalType::Phone
                    && spelled_number(&p.value) == Some(self.e164)
            })
            .map(|p| p.value.as_str())
            .min()
            .map_or_else(|| self.formatted_e164(), str::to_owned)
    }
}

/// The number a spelling names, as a directory gives it: an optional `tel:`,
/// then the number with its separators (`-`, `.`, brackets, spaces). `None`
/// when it names no number.
pub fn spelled_number(value: &str) -> Option<u64> {
    let number = value.strip_prefix("tel:").unwrap_or(value);
    super::registration::parse_e164(&without_separators(number)).ok()
}

/// `text` without the visual separators of RFC 3966 section 3 and the spaces
/// directories write.
fn without_separators(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, '-' | '.' | '(' | ')' | ' '))
        .collect()
}

/// A phone as a directory spells a contact: a number, and optionally its
/// extension as the `;ext=` parameter (RFC 3966 section 3), the form
/// [`ProfilePhone::formatted_e164`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpelledPhone<'a> {
    /// The number's own spelling, without the extension: what a login is
    /// made of.
    pub number: &'a str,
    pub e164: u64,
    pub extension: Option<u32>,
}

/// The contact `value` spells. `None` when it names no number, carries an
/// extension that is not digits, or carries any other parameter: none is
/// kept, so none is silently dropped.
pub fn spelled_phone(value: &str) -> Option<SpelledPhone<'_>> {
    let (number, extension) = match value.split_once(';') {
        None => (value, None),
        Some((number, parameter)) => {
            let (name, digits) = parameter.split_once('=')?;
            if !name.eq_ignore_ascii_case("ext") {
                return None;
            }
            let digits = without_separators(digits);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (number, Some(digits.parse().ok()?))
        }
    };
    Some(SpelledPhone {
        number,
        e164: spelled_number(number)?,
        extension,
    })
}

/// Predefined phone label types (matches SCIM `type` + vCard `TYPE` + Apple Contacts).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PhoneLabel {
    #[default]
    Mobile,
    Home,
    Work,
    Fax,
    Pager,
    Main,
    Other,
    /// User-defined label. `ProfilePhone.custom_label` holds the text.
    Custom,
}

impl PhoneLabel {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Mobile => "mobile",
            Self::Home => "home",
            Self::Work => "work",
            Self::Fax => "fax",
            Self::Pager => "pager",
            Self::Main => "main",
            Self::Other => "other",
            Self::Custom => "custom",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "mobile" | "cell" => Self::Mobile,
            "home" => Self::Home,
            "work" => Self::Work,
            "fax" => Self::Fax,
            "pager" => Self::Pager,
            "main" => Self::Main,
            "other" => Self::Other,
            "custom" => Self::Custom,
            _ => Self::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_formatted_e164_without_extension() {
        let phone = ProfilePhone {
            id: ProfilePhoneId::new(),
            profile_id: ProfileId::generate(),
            e164: 380501234567,
            extension: None,
            label: PhoneLabel::Mobile,
            custom_label: None,
            is_primary: true,
            can_receive_sms: true,
            can_receive_fax: false,
            can_receive_voice: true,
            verified: true,
            verified_at: Some(Timestamp::now()),
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        };
        assert_eq!(phone.formatted_e164(), "+380501234567");
    }

    #[test]
    fn test_formatted_e164_with_extension() {
        let phone = ProfilePhone {
            id: ProfilePhoneId::new(),
            profile_id: ProfileId::generate(),
            e164: 14185551234,
            extension: Some(102),
            label: PhoneLabel::Work,
            custom_label: None,
            is_primary: false,
            can_receive_sms: false,
            can_receive_fax: true,
            can_receive_voice: true,
            verified: false,
            verified_at: None,
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        };
        assert_eq!(phone.formatted_e164(), "+14185551234;ext=102");
    }

    #[test]
    fn test_phone_label_roundtrip() {
        for label in [
            PhoneLabel::Mobile,
            PhoneLabel::Home,
            PhoneLabel::Work,
            PhoneLabel::Fax,
            PhoneLabel::Pager,
            PhoneLabel::Main,
            PhoneLabel::Other,
            PhoneLabel::Custom,
        ] {
            let s = label.as_str();
            let parsed = PhoneLabel::from_str_lossy(s);
            assert_eq!(parsed, label);
        }
    }

    #[test]
    fn test_phone_label_from_scim_type() {
        assert_eq!(PhoneLabel::from_str_lossy("cell"), PhoneLabel::Mobile);
        assert_eq!(PhoneLabel::from_str_lossy("WORK"), PhoneLabel::Work);
        assert_eq!(PhoneLabel::from_str_lossy("unknown"), PhoneLabel::Other);
    }

    #[test]
    fn test_phone_label_serde() {
        let json = serde_json::to_string(&PhoneLabel::Mobile).unwrap();
        assert_eq!(json, r#""mobile""#);
        let parsed: PhoneLabel = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, PhoneLabel::Mobile);
    }

    #[test]
    fn test_profile_phone_id_unique() {
        let a = ProfilePhoneId::new();
        let b = ProfilePhoneId::new();
        assert_ne!(a, b);
    }
}
