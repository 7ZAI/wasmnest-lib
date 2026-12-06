//! 命令分派门禁用例（WASM 应用插件面）。
//!
//! 静态 Rust 插件面（`invoke_static_command` / `list_rust_commands` / terminal
//! handler 管道）已于 2026-12-04 整面退役（issue #16），对应用例随之删除；
//! 本文件只保留通用分派门禁（身份 / 来源）与消息投递器用例。

use super::scaffold::*;
use super::*;

// ==================== Rust Command Dispatch ====================

#[tokio::test(flavor = "multi_thread")]
async fn test_invoke_rust_command_gates() {
    let host = setup_host().await;
    // 未注册 / 未激活 → Err（调用者身份门禁）
    let err = host
        .invoke_rust_command("com.missing", "cmd", json!({}))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not activated"));

    // TS-only 插件（FileScan）→ 拒绝 Rust command
    host.plugins.write().await.insert(
        TEST_PLUGIN_ID.to_string(),
        make_plugin(
            TEST_PLUGIN_ID,
            PluginSource::FileScan,
            PluginState::Activated,
        ),
    );
    let err = host
        .invoke_rust_command(TEST_PLUGIN_ID, "cmd", json!({}))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("TS-only"));
}

// 静态插件分派用例（`invoke_static_command` 成功/未找到/处理器报错）、
// command 列表命名空间解析、terminal handler 管道用例均随该面退役删除
// （2026-12-04，issue #16）：内核不再有 `rust_command_handlers` /
// `rust_terminal_handlers` 两张表，分派只对 WASM 应用插件生效。

// ==================== MessageDispatcher ====================

#[tokio::test(flavor = "multi_thread")]
async fn test_message_dispatcher_is_activated() {
    let host = setup_host().await;
    assert!(!MessageDispatcher::is_activated(&host, "com.missing"));

    host.plugins.write().await.insert(
        TEST_PLUGIN_ID.to_string(),
        make_plugin(
            TEST_PLUGIN_ID,
            PluginSource::FileScan,
            PluginState::Activated,
        ),
    );
    assert!(MessageDispatcher::is_activated(&host, TEST_PLUGIN_ID));

    host.plugins.write().await.insert(
        "com.wasmnest.d".to_string(),
        make_plugin(
            "com.wasmnest.d",
            PluginSource::FileScan,
            PluginState::Deactivated,
        ),
    );
    assert!(!MessageDispatcher::is_activated(&host, "com.wasmnest.d"));
}
