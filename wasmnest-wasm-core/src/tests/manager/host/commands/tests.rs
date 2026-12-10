use super::*;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use wasmnest_base::error::AppError;
use wasmnest_host_sqlite::Database;
/// 构造最小 PluginHost（路由错误分支测试）
///
/// 空插件目录 + 内存 DB；wasmtime 初始化一次。auth_service 测试同模式。
async fn test_plugin_host() -> Arc<PluginHost> {
    let db = Arc::new(Mutex::new(
        Database::new(Path::new(":memory:")).expect("in-memory db"),
    ));
    db.lock()
        .expect("db lock")
        .init_schema()
        .expect("init schema");
    let dir = std::env::temp_dir().join(format!("wasmnest-cmd-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let host = PluginHost::new(
        crate::manager::host::tests::sqlite_test_parts(db, dir.clone()),
        &dir,
        &dir,
        crate::manager::host::HostAssemblyParts {
            first_party_dirs: Vec::new(),
            abi: crate::runtime::AbiPolicy::UNCONSTRAINED,
            host_facts: std::sync::Arc::new(crate::host_api::ports::UnimplementedHostFacts),
            platform_picker: None,
            service_registry: None,
        },
    )
    .await;
    host.init_message_bus().await;
    host
}

/// 未激活插件 → 拒绝（路由首道门禁）
#[tokio::test]
async fn invoke_rust_command_rejects_inactive_plugin() {
    let host = test_plugin_host().await;
    let err = host
        .invoke_rust_command("com.wasmnest.nonexistent", "foo", serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not activated"), "实际: {err}");
}

// ==================== 插件错误信封 ====================

/// 正例：标记 JSON → UserFacing 透传 code + params
#[test]
fn business_marker_passthrough_code_and_params() {
    let err = plugin_command_error(
        "com.wasmnest.bedcode",
        "session.input",
        r#"{"__wasmnest_error__":true,"code":"com.wasmnest.bedcode.session.error.sessionNotFound","params":{"sessionId":"s-1"}}"#,
    );
    let AppError::UserFacing {
        code,
        params,
        detail,
    } = err
    else {
        panic!("应为 UserFacing，实际: {err}");
    };
    assert_eq!(code, "com.wasmnest.bedcode.session.error.sessionNotFound");
    assert_eq!(params, serde_json::json!({ "sessionId": "s-1" }));
    assert!(
        detail.contains("session.input"),
        "detail 应带命令上下文: {detail}"
    );
}

/// 正例：标记信封 params 缺失 → Null 透传
#[test]
fn business_marker_without_params_passthrough_null() {
    let err = plugin_command_error(
        "com.wasmnest.demo",
        "cmd",
        r#"{"__wasmnest_error__":true,"code":"com.wasmnest.demo.simple"}"#,
    );
    let AppError::UserFacing { params, .. } = err else {
        panic!("应为 UserFacing")
    };
    assert_eq!(params, serde_json::Value::Null);
}

/// 反例：普通错误字符串（未标记）→ 兜底码 + plugin 标识参数，原文只进 detail
#[test]
fn plain_error_falls_back_to_host_internal() {
    let err = plugin_command_error(
        "com.wasmnest.legacy",
        "old.cmd",
        "database locked at path /secret/db",
    );
    let AppError::UserFacing {
        code,
        params,
        detail,
    } = err
    else {
        panic!("应为 UserFacing")
    };
    assert_eq!(code, wasmnest_base::error::DEFAULT_ERROR_CODE);
    assert_eq!(
        params,
        serde_json::json!({ "plugin": "com.wasmnest.legacy" })
    );
    assert!(
        detail.contains("database locked"),
        "detail 只进日志: {detail}"
    );
}

/// 反例：畸形标记（marker 非 true / code 非字符串 / 非法 JSON）→ 兜底
#[test]
fn malformed_marker_falls_back_to_host_internal() {
    for raw in [
        r#"{"__wasmnest_error__":false,"code":"x"}"#,
        r#"{"__wasmnest_error__":true,"code":123}"#,
        r#"{"__wasmnest_error__":true}"#,
        r#"not json at all"#,
        r#"{"code":"x"}"#,
    ] {
        assert!(
            parse_business_marker(raw).is_none(),
            "畸形标记应当拒绝: {raw}"
        );
    }
}

/// 正例：parse_business_marker 形状矩阵（合法输入全部透传）
#[test]
fn parse_business_marker_accepts_valid_shapes() {
    assert_eq!(
        parse_business_marker(r#"{"__wasmnest_error__":true,"code":"a.b.c","params":{}}"#),
        Some(("a.b.c".to_string(), serde_json::json!({})))
    );
    assert!(
        parse_business_marker(r#"{"__wasmnest_error__":true,"code":"a.b","params":null}"#)
            .is_some()
    );
    assert!(
        parse_business_marker(r#"{"__wasmnest_error__":true,"code":"a.b","extra":1}"#).is_some(),
        "额外字段应忽略"
    );
}

/// 机制码：未激活 → host.plugin.not-activated；Display 语义保持（既有断言兼容）
#[tokio::test]
async fn invoke_rust_command_mechanism_codes_are_user_facing() {
    let host = test_plugin_host().await;
    let err = host
        .invoke_rust_command("com.wasmnest.nonexistent", "foo", serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not activated"), "实际: {err}");
}
