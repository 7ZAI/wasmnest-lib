use super::*;

#[test]
fn workers_block_uses_camel_case_and_skips_defaults() {
    // 未声明：wire 形状零变化
    let bare = PluginManifest {
        id: "com.wasmnest.worker".to_string(),
        name: "w".to_string(),
        version: "1.0.0".to_string(),
        ..Default::default()
    };
    assert!(
        serde_json::to_value(&bare)
            .unwrap()
            .get("workers")
            .is_none(),
        "未声明 workers 不得出现在 wire 形状里（漂移锁双侧同形的前提）"
    );

    // 完整条目：camelCase 字段名 + 缺省省略
    let declared = PluginManifest {
        workers: vec![WorkerDecl {
            name: "hasher".to_string(),
            file: "hasher.wasm".to_string(),
            wasm_hash: "deadbeef".to_string(),
            resource_overrides: None,
        }],
        ..Default::default()
    };
    let value = serde_json::to_value(&declared).unwrap();
    let entry = &value["workers"][0];
    assert_eq!(entry["name"], "hasher");
    assert_eq!(entry["file"], "hasher.wasm");
    assert_eq!(entry["wasmHash"], "deadbeef");
    assert!(
        entry.get("resourceOverrides").is_none(),
        "缺省资源覆盖不得出现在 wire 形状里"
    );

    // 反序列化回读等价（显式声明的字段保形）
    let roundtrip: PluginManifest = serde_json::from_value(value).unwrap();
    assert_eq!(roundtrip.workers, declared.workers);

    // 最小条目：wasmHash 缺省空串（= 不校验，与主 wasmHash 同语义）、
    // 资源覆盖缺省 None（继承缺省档）
    let minimal: PluginManifest = serde_json::from_str(
        r#"{"id":"com.wasmnest.worker","name":"w","version":"1.0.0","platform":"both",
                "workers":[{"name":"n","file":"n.wasm"}]}"#,
    )
    .expect("最小 worker 条目应可解析");
    assert_eq!(minimal.workers.len(), 1);
    assert_eq!(minimal.workers[0].wasm_hash, "");
    assert!(minimal.workers[0].resource_overrides.is_none());

    // 空 wasmHash 在 wire 里显式为空串（与主 wasmHash 的既有行为一致——
    // 2026-10-28 审核裁决保持该形状；T4 SDK 类型照此对齐）
    let serialized = serde_json::to_value(&minimal).unwrap();
    assert_eq!(serialized["workers"][0]["wasmHash"], "");
}
