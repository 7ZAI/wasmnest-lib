//! 本地化展示名：wire 形状（camelCase / 缺省省略）+ 语言回退顺序
use super::*;

#[test]
fn name_i18n_wire_shape_and_roundtrip() {
    let bare = PluginManifest {
        id: "com.wasmnest.demo".to_string(),
        name: "Demo".to_string(),
        version: "1.0.0".to_string(),
        ..Default::default()
    };
    assert!(
        serde_json::to_value(&bare)
            .unwrap()
            .get("nameI18n")
            .is_none(),
        "未声明本地化名不得出现在 wire 形状里（旧 manifest 零迁移）"
    );

    let manifest: PluginManifest = serde_json::from_str(
        r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "nameI18n": { "zh-CN": "示例", "en": "Demo" }
            }"#,
    )
    .expect("带 nameI18n 的清单应可解析");
    assert_eq!(manifest.name_i18n.len(), 2);

    let value = serde_json::to_value(&manifest).unwrap();
    assert_eq!(value["nameI18n"]["zh-CN"], "示例");
    let roundtrip: PluginManifest = serde_json::from_value(value).unwrap();
    assert_eq!(roundtrip.name_i18n, manifest.name_i18n);
}

#[test]
fn display_name_prefers_exact_then_language_then_fallback_locale_then_name() {
    let manifest: PluginManifest = serde_json::from_str(
        r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "nameI18n": { "zh-CN": "示例", "zh": "示例（通用）", "en": "Demo EN", "fr": "Démo" }
            }"#,
    )
    .unwrap();

    // 精确匹配优先于主语言
    assert_eq!(manifest.display_name("zh-CN", "en"), "示例");
    // 只有主语言时退到主语言
    assert_eq!(manifest.display_name("zh-TW", "en"), "示例（通用）");
    // 本语言没有 → 缺省语言（fallbackLocale）
    assert_eq!(manifest.display_name("ja", "en"), "Demo EN");
    // 大小写不敏感
    assert_eq!(manifest.display_name("ZH-cn", "en"), "示例");
    // `_` 与 `-` 等价（zh_CN ≡ zh-CN）
    let underscored: PluginManifest = serde_json::from_str(
            r#"{"id":"com.wasmnest.demo","name":"Demo","version":"1.0.0","platform":"both","nameI18n":{"zh_CN":"下划线"}}"#,
        )
        .unwrap();
    assert_eq!(underscored.display_name("zh-CN", "en"), "下划线");
    // 全都不匹配 → name
    let bare: PluginManifest = serde_json::from_str(
        r#"{"id":"com.wasmnest.demo","name":"Demo","version":"1.0.0","platform":"both"}"#,
    )
    .unwrap();
    assert_eq!(bare.display_name("zh-CN", "zh-CN"), "Demo");
}

#[test]
fn blank_name_i18n_value_is_treated_as_absent() {
    let manifest: PluginManifest = serde_json::from_str(
        r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "nameI18n": { "zh-CN": "   ", "en": "Demo EN" }
            }"#,
    )
    .unwrap();
    assert_eq!(manifest.display_name("zh-CN", "en"), "Demo EN");
}
