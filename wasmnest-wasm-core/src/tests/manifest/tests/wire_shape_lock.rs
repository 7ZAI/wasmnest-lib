use super::*;

/// plugin.json 的 **wire 形状锁**（无 SDK 对照版）
///
/// 原判据是「中性 manifest 序列化 == 桌面 SDK manifest 序列化」（双侧同形）。
/// 静态 Rust 插件面退役后（2026-12-04）内核不再依赖端 SDK，
/// 对照物因此改为**形状不变量本身**：
/// - 键名一律 camelCase，出现任何 `snake_case` 键即红（改名 = 破坏 guest 面契约）；
/// - 契约必填键必须在场；
/// - opt-in 字段（`backgroundTransport`）缺省不得出现在 wire 形状里。
///
/// 这些不变量与 SDK 侧逐字一致的要求仍由测试仓 wire 漂移锁
/// （`wasmnest-test/cross-end-tests/tests/wire_drift_locks.rs`）对副本侧钉住。
#[test]
fn neutral_manifest_wire_shape_is_camel_case_and_opt_in_omits_defaults() {
    let manifest = PluginManifest {
        id: "com.wasmnest.drift".to_string(),
        name: "Drift".to_string(),
        version: "1.0.0".to_string(),
        ..Default::default()
    };
    let json = serde_json::to_value(&manifest).unwrap();
    let obj = json.as_object().expect("manifest 必须序列化为对象");

    for key in ["id", "name", "version", "pluginType", "main", "permissions"] {
        // 必填项 id / name / version 恒在场；其余由 #[serde(default)] 决定是否省略，
        // 故只在场时校验大小写（键名规则本身由下一条断言统一钉）
        if obj.contains_key(key) || matches!(key, "id" | "name" | "version") {
            assert!(obj.contains_key(key), "wire 形状缺必填键 `{key}`");
        }
    }
    assert!(
        obj.keys().all(|k| !k.contains('_')),
        "wire 形状出现 snake_case 键（guest 面契约破坏）：{:?}",
        obj.keys().filter(|k| k.contains('_')).collect::<Vec<_>>()
    );
    assert!(
        !obj.contains_key("backgroundTransport"),
        "opt-in 字段缺省不得出现在 wire 形状里"
    );

    // opt-in 声明：写 true 后必须出现在 wire 形状（字段名仍是 camelCase）
    let opted_in = PluginManifest {
        background_transport: true,
        ..manifest
    };
    let json = serde_json::to_value(&opted_in).unwrap();
    assert_eq!(json["backgroundTransport"], serde_json::json!(true));
}
