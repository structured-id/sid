use super::*;

#[test]
fn test_parse_simple() {
    let prefs = parse_accept_language("en");
    assert_eq!(prefs.len(), 1);
    assert_eq!(prefs[0].tag, "en");
    assert_eq!(prefs[0].quality, 1.0);
}

#[test]
fn test_parse_multiple_with_quality() {
    let prefs = parse_accept_language("de, en;q=0.8, fr;q=0.5");
    assert_eq!(prefs.len(), 3);
    assert_eq!(prefs[0].tag, "de");
    assert_eq!(prefs[0].quality, 1.0);
    assert_eq!(prefs[1].tag, "en");
    assert_eq!(prefs[1].quality, 0.8);
    assert_eq!(prefs[2].tag, "fr");
    assert_eq!(prefs[2].quality, 0.5);
}

#[test]
fn test_parse_with_region() {
    let prefs = parse_accept_language("en-US, en;q=0.9");
    assert_eq!(prefs[0].tag, "en-us");
    assert_eq!(prefs[1].tag, "en");
}

#[test]
fn test_parse_empty() {
    let prefs = parse_accept_language("");
    assert!(prefs.is_empty());
}

#[test]
fn test_parse_whitespace() {
    let prefs = parse_accept_language("  en ,  de ; q=0.5  ");
    assert_eq!(prefs.len(), 2);
    assert_eq!(prefs[0].tag, "en");
    assert_eq!(prefs[1].tag, "de");
}

#[test]
fn test_parse_quality_clamped() {
    let prefs = parse_accept_language("en;q=1.5, de;q=-0.5");
    assert_eq!(prefs[0].quality, 1.0);
    assert_eq!(prefs[1].quality, 0.0);
}

#[test]
fn test_negotiate_exact_match() {
    assert_eq!(negotiate_locale("en"), "en");
}

#[test]
fn test_negotiate_region_fallback() {
    // en-US → en (base language match)
    assert_eq!(negotiate_locale("en-US"), "en");
}

#[test]
fn test_negotiate_unknown_fallback() {
    assert_eq!(negotiate_locale("xx-YY"), "en");
}

#[test]
fn test_negotiate_empty() {
    assert_eq!(negotiate_locale(""), "en");
}

#[test]
fn test_negotiate_wildcard_skipped() {
    // Wildcard alone should fall back to en
    assert_eq!(negotiate_locale("*"), "en");
}

#[test]
fn test_negotiate_quality_order() {
    // Even though de comes first, en has higher quality
    let locale = negotiate_locale("de;q=0.5, en;q=0.9");
    assert_eq!(locale, "en");
}

#[test]
fn test_negotiate_first_available_wins() {
    // Both have quality 1.0, de listed first
    // But only en is available (without i18n-de feature)
    #[cfg(not(feature = "i18n-de"))]
    {
        let locale = negotiate_locale("de, en");
        assert_eq!(locale, "en");
    }
}
