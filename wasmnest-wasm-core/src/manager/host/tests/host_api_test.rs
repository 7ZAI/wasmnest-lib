//! PluginHost 状态与访问器用例（状态机 + 懒激活判据 + 插件列表投影）。
//!
//! 静态注册 Rust 插件面已于 2026-12-04 整面退役（issue #16）：相关用例删除，
//! 本文件只覆盖 WASM 应用插件的宿主状态面。

use super::scaffold::*;
use super::*;

// 静态注册 Rust 插件用例（builtin 常驻激活 / on_startup 回调 / 命令路由 /
// 停用-重启跳过 WASM phase）随该面整面退役删除（2026-12-04，issue #16）。

// ==================== Accessors ====================

#[tokio::test(flavor = "multi_thread")]
async fn test_accessors_return_shared_arcs() {
    let host = setup_host().await;
    // getter 返回的是与字段共享的同一 Arc（Clone 语义）
    assert!(Arc::ptr_eq(host.registry(), &host.registry));
    assert!(Arc::ptr_eq(host.permission(), &host.permission));
    assert!(Arc::ptr_eq(host.storage(), &host.storage));
    assert!(Arc::ptr_eq(host.wasm_runtime(), &host.wasm_runtime));
    assert!(Arc::ptr_eq(host.message_bus(), &host.message_bus));
    assert!(Arc::ptr_eq(host.wasm_host_ctx(), &host.wasm_host_ctx));
}

// ==================== Plugins Map 查询 ====================

#[tokio::test(flavor = "multi_thread")]
async fn test_list_plugins_and_get_plugin() {
    let host = setup_host().await;
    host.plugins.write().await.insert(
        TEST_PLUGIN_ID.to_string(),
        make_plugin(
            TEST_PLUGIN_ID,
            PluginSource::FileScan,
            PluginState::Activated,
        ),
    );
    host.plugins.write().await.insert(
        "com.wasmnest.user".to_string(),
        make_plugin(
            "com.wasmnest.user",
            PluginSource::UserInstalled,
            PluginState::Deactivated,
        ),
    );

    let list = host.list_plugins().await;
    assert_eq!(list.len(), 2);
    // 来源映射到前端友好字符串（静态 Rust 插件面退役后只剩扫描 / 用户安装 / WASM）
    let scanned = list.iter().find(|p| p.id == TEST_PLUGIN_ID).unwrap();
    assert_eq!(scanned.source, "scanned");
    assert_eq!(scanned.state, PluginState::Activated);
    let user = list.iter().find(|p| p.id == "com.wasmnest.user").unwrap();
    assert_eq!(user.source, "user-installed");

    // get_plugin：命中与未命中
    assert!(host.get_plugin("com.missing").await.is_none());
    let info = host.get_plugin(TEST_PLUGIN_ID).await.unwrap();
    assert_eq!(info.id, TEST_PLUGIN_ID);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_is_activated_by_state() {
    let host = setup_host().await;
    // 未注册插件 → false
    assert!(!host.is_activated("com.missing").await);

    for (state, expected) in [
        (PluginState::Loaded, false),
        (PluginState::Activated, true),
        (PluginState::Deactivated, false),
        (
            PluginState::Error {
                error: "boom".into(),
            },
            false,
        ),
    ] {
        host.plugins.write().await.insert(
            TEST_PLUGIN_ID.to_string(),
            make_plugin(TEST_PLUGIN_ID, PluginSource::FileScan, state),
        );
        assert_eq!(host.is_activated(TEST_PLUGIN_ID).await, expected);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_mark_error_updates_state() {
    let host = setup_host().await;
    host.plugins.write().await.insert(
        TEST_PLUGIN_ID.to_string(),
        make_plugin(
            TEST_PLUGIN_ID,
            PluginSource::FileScan,
            PluginState::Activated,
        ),
    );

    host.mark_error(TEST_PLUGIN_ID, "hooks install failed".to_string())
        .await;
    let info = host.get_plugin(TEST_PLUGIN_ID).await.unwrap();
    assert_eq!(
        info.state,
        PluginState::Error {
            error: "hooks install failed".to_string()
        }
    );

    // 未注册插件：静默 no-op，不 panic
    host.mark_error("com.missing", "x".to_string()).await;
    assert!(host.get_plugin("com.missing").await.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn test_get_activated_state_excludes_static() {
    let host = setup_host().await;
    host.plugins.write().await.insert(
        TEST_PLUGIN_ID.to_string(),
        make_plugin(
            TEST_PLUGIN_ID,
            PluginSource::FileScan,
            PluginState::Activated,
        ),
    );
    host.plugins.write().await.insert(
        "com.wasmnest.ts".to_string(),
        make_plugin(
            "com.wasmnest.ts",
            PluginSource::FileScan,
            PluginState::Deactivated,
        ),
    );
    let map = host.get_activated_state().await;
    assert_eq!(map.len(), 2);
    assert_eq!(map.get(TEST_PLUGIN_ID), Some(&true));
    assert_eq!(map.get("com.wasmnest.ts"), Some(&false));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_should_lazy_activate_rules() {
    let host = setup_host().await;
    // 未注册 → false
    assert!(!host.should_lazy_activate("com.missing").await);

    // Loaded + 有命令贡献 → 需要按需激活
    let mut plugin = make_plugin(TEST_PLUGIN_ID, PluginSource::FileScan, PluginState::Loaded);
    plugin.manifest.contributes = PluginContributes {
        commands: vec![crate::manifest::CommandContribution {
            id: "test.cmd".into(),
            title: "T".into(),
            icon: None,
            cli: None,
        }],
        ..Default::default()
    };
    host.plugins
        .write()
        .await
        .insert(TEST_PLUGIN_ID.to_string(), plugin);
    assert!(host.should_lazy_activate(TEST_PLUGIN_ID).await);

    // 无任何扩展点贡献 → false（激活无意义）
    host.plugins.write().await.insert(
        "com.wasmnest.empty".to_string(),
        make_plugin(
            "com.wasmnest.empty",
            PluginSource::FileScan,
            PluginState::Loaded,
        ),
    );
    assert!(!host.should_lazy_activate("com.wasmnest.empty").await);

    // 已激活/已停用/错误态 → false（仅 Loaded 态参与按需激活）
    host.plugins.write().await.insert(
        "com.wasmnest.act".to_string(),
        make_plugin(
            "com.wasmnest.act",
            PluginSource::FileScan,
            PluginState::Activated,
        ),
    );
    assert!(!host.should_lazy_activate("com.wasmnest.act").await);
}
