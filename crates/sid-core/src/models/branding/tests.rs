use super::*;

#[test]
fn test_design_tokens_default() {
    let tokens = DesignTokens::default();
    assert_eq!(tokens.color_primary, "#1a73e8");
    assert_eq!(tokens.color_background, "#ffffff");
    assert_eq!(tokens.button_style, ButtonStyle::Rounded);
}

#[test]
fn test_branding_config_serde() {
    let config = BrandingConfig {
        id: BrandingConfigId::generate(),
        project_id: ProjectId::generate(),
        status: BrandingStatus::Draft,
        revision: 0,
        assets: BrandingAssets {
            logo_url: Some("https://acme.com/logo.svg".into()),
            favicon_url: None,
            background: Some(BackgroundConfig::Color {
                value: "#f5f5f5".into(),
            }),
        },
        tokens: DesignTokens::default(),
        dark_mode: DarkModeConfig {
            enabled: true,
            tokens: DarkModeTokens {
                color_background: Some("#1e1e1e".into()),
                color_text: Some("#e8eaed".into()),
                ..Default::default()
            },
        },
        text: BrandingText {
            login_title: Some("Sign in to Acme".into()),
            ..Default::default()
        },
        created_at: jiff::Timestamp::now(),
        updated_at: jiff::Timestamp::now(),
    };

    let json = serde_json::to_string(&config).unwrap();
    let parsed: BrandingConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.status, BrandingStatus::Draft);
    assert_eq!(
        parsed.assets.logo_url.as_deref(),
        Some("https://acme.com/logo.svg")
    );
    assert!(parsed.dark_mode.enabled);
}

#[test]
fn test_background_config_variants() {
    let color = BackgroundConfig::Color {
        value: "#ffffff".into(),
    };
    let json = serde_json::to_string(&color).unwrap();
    assert!(json.contains("\"type\":\"color\""));

    let image = BackgroundConfig::Image {
        url: "https://example.com/bg.jpg".into(),
    };
    let json = serde_json::to_string(&image).unwrap();
    assert!(json.contains("\"type\":\"image\""));

    let gradient = BackgroundConfig::Gradient {
        value: "linear-gradient(135deg, #667eea, #764ba2)".into(),
    };
    let json = serde_json::to_string(&gradient).unwrap();
    assert!(json.contains("\"type\":\"gradient\""));
}

#[test]
fn test_branding_status_display() {
    assert_eq!(BrandingStatus::Draft.to_string(), "draft");
    assert_eq!(BrandingStatus::Published.to_string(), "published");
    assert_eq!(BrandingStatus::Archived.to_string(), "archived");
}

#[test]
fn test_button_style_serde() {
    let styles = [ButtonStyle::Rounded, ButtonStyle::Square, ButtonStyle::Pill];
    for style in &styles {
        let json = serde_json::to_string(style).unwrap();
        let parsed: ButtonStyle = serde_json::from_str(&json).unwrap();
        assert_eq!(&parsed, style);
    }
}

#[test]
fn test_relative_luminance() {
    // White = 1.0
    let white = relative_luminance("#ffffff").unwrap();
    assert!((white - 1.0).abs() < 0.001);

    // Black = 0.0
    let black = relative_luminance("#000000").unwrap();
    assert!(black.abs() < 0.001);

    // Invalid
    assert!(relative_luminance("not-a-color").is_none());
    assert!(relative_luminance("#fff").is_none()); // 3-digit not supported
}

#[test]
fn test_contrast_ratio_black_white() {
    let ratio = contrast_ratio("#000000", "#ffffff").unwrap();
    assert!((ratio - 21.0).abs() < 0.1);
}

#[test]
fn test_contrast_ratio_same_color() {
    let ratio = contrast_ratio("#1a73e8", "#1a73e8").unwrap();
    assert!((ratio - 1.0).abs() < 0.001);
}

#[test]
fn test_check_contrast_aa() {
    // Black on white = 21:1 → AA normal pass
    assert_eq!(
        check_contrast("#000000", "#ffffff"),
        Some(WcagLevel::AaNormal)
    );

    // Light gray on white → likely fail
    let level = check_contrast("#cccccc", "#ffffff").unwrap();
    assert_eq!(level, WcagLevel::Fail);
}

#[test]
fn test_default_theme_contrast() {
    // Verify SID default theme passes WCAG AA
    let tokens = DesignTokens::default();
    let level = check_contrast(&tokens.color_text, &tokens.color_background).unwrap();
    assert_eq!(level, WcagLevel::AaNormal);
}

#[test]
fn test_design_tokens_serde_with_defaults() {
    // Deserialize with missing fields should use defaults
    let json = r##"{"color_primary": "#ff0000"}"##;
    let tokens: DesignTokens = serde_json::from_str(json).unwrap();
    assert_eq!(tokens.color_primary, "#ff0000");
    assert_eq!(tokens.color_background, "#ffffff"); // default
    assert_eq!(tokens.font_family, "Inter, system-ui, sans-serif"); // default
}

#[test]
fn test_dark_mode_config_default() {
    let dark = DarkModeConfig::default();
    assert!(!dark.enabled);
    assert!(dark.tokens.color_background.is_none());
}

#[test]
fn test_branding_text_default() {
    let text = BrandingText::default();
    assert!(text.login_title.is_none());
    assert!(text.terms_url.is_none());
}

#[test]
fn test_branding_config_id_unique() {
    let id1 = BrandingConfigId::generate();
    let id2 = BrandingConfigId::generate();
    assert_ne!(id1, id2);
}

#[test]
fn test_custom_tokens() {
    let mut tokens = DesignTokens::default();
    tokens
        .custom
        .insert("color-accent".into(), "#e91e63".into());
    tokens
        .custom
        .insert("shadow-depth".into(), "0 2px 4px rgba(0,0,0,0.1)".into());

    let json = serde_json::to_string(&tokens).unwrap();
    let parsed: DesignTokens = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.custom.get("color-accent").unwrap(), "#e91e63");
}
