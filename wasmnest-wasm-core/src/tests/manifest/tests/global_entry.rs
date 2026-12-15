//! 全局入口贡献面：wire 形状 + 装载期权限一致性检查
use super::*;

/// `contributes.globalEntries` 的 camelCase wire 形状与缺省（order 缺省 100）
#[test]
fn global_entries_wire_shape_and_defaults() {
    let manifest: PluginManifest = serde_json::from_str(
        r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": {
                    "globalEntries": [
                        { "id": "nest", "title": "Nest" },
                        { "id": "b", "title": "B", "order": 5 }
                    ]
                }
            }"#,
    )
    .unwrap();
    assert_eq!(manifest.contributes.global_entries.len(), 2);
    assert_eq!(
        manifest.contributes.global_entries[0].order, 100,
        "缺省 order = 100"
    );
    assert_eq!(manifest.contributes.global_entries[1].order, 5);
    assert!(manifest.contributes.global_entries[0].icon.is_none());

    // 序列化回读等价（camelCase key 保形）
    let value = serde_json::to_value(&manifest).unwrap();
    assert_eq!(value["contributes"]["globalEntries"][0]["id"], "nest");
    assert_eq!(value["contributes"]["globalEntries"][0]["order"], 100);
}

/// 未声明全局入口：wire 形状不出现 `globalEntries` 键（旧 manifest 零迁移）
#[test]
fn empty_global_entries_omitted_from_wire() {
    let manifest = PluginManifest::default();
    let value = serde_json::to_value(&manifest).unwrap();
    assert!(value["contributes"].get("globalEntries").is_none());
}

/// `contributes.globalOverlay` 的 camelCase wire 形状与缺省（order 缺省 100）
#[test]
fn global_overlay_wire_shape_and_defaults() {
    let manifest: PluginManifest = serde_json::from_str(
        r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": {
                    "globalOverlay": {
                        "id": "nest", "title": "Nest", "glyph": "sparkles", "ballSize": 52
                    }
                }
            }"#,
    )
    .unwrap();
    let overlay = manifest
        .contributes
        .global_overlay
        .as_ref()
        .expect("globalOverlay 应反序列化");
    assert_eq!(overlay.id, "nest");
    assert_eq!(overlay.title, "Nest");
    assert_eq!(overlay.glyph.as_deref(), Some("sparkles"));
    assert_eq!(overlay.order, 100, "缺省 order = 100");
    assert_eq!(overlay.ball_size, Some(52.0));
    assert!(overlay.icon.is_none());

    let value = serde_json::to_value(&manifest).unwrap();
    assert_eq!(value["contributes"]["globalOverlay"]["id"], "nest");
    assert_eq!(value["contributes"]["globalOverlay"]["order"], 100);
    assert_eq!(value["contributes"]["globalOverlay"]["ballSize"], 52.0);
}

/// 未声明浮层：wire 形状不出现 `globalOverlay` 键（旧 manifest 零迁移）
#[test]
fn absent_global_overlay_omitted_from_wire() {
    let manifest = PluginManifest::default();
    let value = serde_json::to_value(&manifest).unwrap();
    assert!(value["contributes"].get("globalOverlay").is_none());
}

/// 权限一致性检查：声明入口但未持权 / 已持权两条路径都走通（warn 不阻断）
#[test]
fn check_global_entry_permission_both_paths() {
    let without: PluginManifest = serde_json::from_str(
        r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": { "globalEntries": [{ "id": "a", "title": "A" }] }
            }"#,
    )
    .unwrap();
    without.check_global_entry_permission(); // 未持权：warn 路径，不 panic

    let with = PluginManifest {
        permissions: vec![PERMISSION_UI_GLOBAL_ENTRY.to_string()],
        ..without
    };
    with.check_global_entry_permission(); // 已持权：静默路径，不 panic
}

/// 浮层同样纳入权限一致性检查：未持权 warn、持权静默
#[test]
fn check_global_overlay_permission_both_paths() {
    let without: PluginManifest = serde_json::from_str(
        r#"{
                "id": "com.wasmnest.demo", "name": "Demo", "version": "1.0.0", "platform": "both",
                "contributes": { "globalOverlay": { "id": "nest", "title": "Nest" } }
            }"#,
    )
    .unwrap();
    without.check_global_entry_permission();

    let with = PluginManifest {
        permissions: vec![PERMISSION_UI_GLOBAL_ENTRY.to_string()],
        ..without
    };
    with.check_global_entry_permission();
}
