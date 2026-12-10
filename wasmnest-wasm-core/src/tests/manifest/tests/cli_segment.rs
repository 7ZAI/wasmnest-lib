//! `CommandContribution.cli` 段的兼容性面：旧 manifest 零回归 + opaque 透传 +
//! 序列化不产新 key（段的严格形状真源在能力仓 CLI 域 crate，这里只测内核职责）。
use super::CommandContribution;

/// 旧 manifest（无 cli 段）解析不受影响，字段为 None
#[test]
fn command_without_cli_segment_parses_as_none() {
    let old: CommandContribution =
        serde_json::from_str(r#"{ "id": "demo.run", "title": "跑一把" }"#).unwrap();
    assert_eq!(old.id, "demo.run");
    assert!(old.icon.is_none());
    assert!(old.cli.is_none(), "无段 manifest 必须解析为 None");
}

/// 有段时 opaque 值原样保留（内核不做形状校验）
#[test]
fn cli_segment_value_passthrough() {
    let segment = serde_json::json!({
        "namespace": "overridden",
        "args": [{ "name": "path", "type": "string", "required": true }]
    });
    let cmd: CommandContribution = serde_json::from_value(serde_json::json!({
        "id": "demo.run",
        "title": "跑一把",
        "cli": segment.clone()
    }))
    .unwrap();
    assert_eq!(cmd.cli.as_ref(), Some(&segment));
}

/// 序列化：无段不产 `cli` key（wire 形状与旧版逐字一致）
#[test]
fn serialization_omits_absent_cli_key() {
    let cmd = CommandContribution {
        id: "demo.run".to_string(),
        title: "跑一把".to_string(),
        icon: None,
        cli: None,
    };
    let value = serde_json::to_value(&cmd).unwrap();
    assert!(value.get("cli").is_none(), "无段不得产出 cli key");
    assert_eq!(value.get("id"), Some(&serde_json::json!("demo.run")));
}
