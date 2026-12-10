//! 应用设置面板贡献面：wire 形状与缺省
use super::*;

/// `contributes.settingsPanel` 的 camelCase wire 形状与缺省（order 缺省 100）
#[test]
fn settings_panel_wire_shape_and_defaults() {
    let manifest: PluginManifest = serde_json::from_str(
        r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": {
                    "settingsPanel": { "id": "nest", "title": "Nest", "description": "模型与对话" }
                }
            }"#,
    )
    .unwrap();
    let panel = manifest.contributes.settings_panel.as_ref().unwrap();
    assert_eq!(panel.id, "nest");
    assert_eq!(panel.title.as_deref(), Some("Nest"));
    assert_eq!(panel.description.as_deref(), Some("模型与对话"));
    assert_eq!(panel.order, 100, "缺省 order = 100");

    let value = serde_json::to_value(&manifest).unwrap();
    assert_eq!(value["contributes"]["settingsPanel"]["id"], "nest");
    assert_eq!(value["contributes"]["settingsPanel"]["order"], 100);
}

/// 未声明设置面板：wire 形状不出现 `settingsPanel` 键（旧 manifest 零迁移）
#[test]
fn absent_settings_panel_omitted_from_wire() {
    let manifest = PluginManifest::default();
    let value = serde_json::to_value(&manifest).unwrap();
    assert!(value["contributes"].get("settingsPanel").is_none());
}
