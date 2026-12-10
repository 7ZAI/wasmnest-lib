use super::*;
use crate::manager::host::HostAssemblyParts;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use wasmnest_host_sqlite::Database;

/// 构造最小 PluginHost（与 commands.rs 测试同模式）
async fn test_plugin_host() -> Arc<PluginHost> {
    let db = Arc::new(Mutex::new(
        Database::new(Path::new(":memory:")).expect("in-memory db"),
    ));
    db.lock()
        .expect("db lock")
        .init_schema()
        .expect("init schema");
    let dir = std::env::temp_dir().join(format!("wasmnest-svc-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let host = PluginHost::new(
        crate::manager::host::tests::sqlite_test_parts(db, dir.clone()),
        &dir,
        &dir,
        HostAssemblyParts {
            first_party_dirs: Vec::new(),
            abi: crate::runtime::AbiPolicy::UNCONSTRAINED,
            host_facts: std::sync::Arc::new(crate::host_api::ports::UnimplementedHostFacts),
            platform_picker: None,
            service_registry: None, // 服务租约注册表
        },
    )
    .await;
    host.init_message_bus().await;
    host
}

/// 在册插件取自身资源目录：等于其 `extension_path`（剥离 verbatim 前缀的形态）
///
/// 这是硬前置：创建编排移交插件后宿主不再产生 `Creating` 事件，
/// 插件只能经本原语拿到资源目录（Agent 集成 hook 脚本源在该目录下）。
#[test]
fn plugin_resource_dir_returns_extension_path_of_registered_plugin() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = std::env::temp_dir().join(format!(
        "wasmnest-resdir-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let plugin_id = "com.wasmnest.test-resdir";
    let plugin_dir = dir.join(plugin_id);
    std::fs::create_dir_all(&plugin_dir).expect("plugin dir");
    // 最小 TS-only 插件（无 rust_library → 不需要 wasm 产物，排除无关变量）
    std::fs::write(
            plugin_dir.join(wasmnest_base::constants::PLUGIN_MANIFEST_FILE),
            format!(
                r#"{{"id": "{}", "name": "ResDir Test", "version": "1.0.0", "platform": "both", "main": "index.js", "permissions": ["storage"]}}"#,
                plugin_id
            ),
        )
        .expect("manifest");

    let host = rt.block_on(async {
        let db = Arc::new(Mutex::new(
            Database::new(Path::new(":memory:")).expect("in-memory db"),
        ));
        db.lock()
            .expect("db lock")
            .init_schema()
            .expect("init schema");
        let host = PluginHost::new(
            crate::manager::host::tests::sqlite_test_parts(db, dir.clone()),
            &dir,
            &dir,
            HostAssemblyParts {
                first_party_dirs: Vec::new(),
                abi: crate::runtime::AbiPolicy::UNCONSTRAINED,
                host_facts: std::sync::Arc::new(crate::host_api::ports::UnimplementedHostFacts),
                platform_picker: None,
                service_registry: None,
            },
        )
        .await;
        host.init_message_bus().await;
        Arc::new(host)
    });

    let got = rt.block_on(host.plugin_resource_dir(plugin_id.to_string()));
    let got = got.expect("已扫描注册的插件必须能取到资源目录");
    assert!(
        !got.trim().is_empty(),
        "资源目录不得为空串（空串会让插件拼出不存在的路径）"
    );
    assert_eq!(
        std::path::Path::new(&got),
        plugin_dir.as_path(),
        "资源目录必须等于插件安装目录（剥离 verbatim 前缀后的形态）"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// 未注册插件取资源目录：显性报错（不静默返回空串）
#[test]
fn plugin_resource_dir_unknown_plugin_errors() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let host = rt.block_on(test_plugin_host());
    let err = rt
        .block_on(host.plugin_resource_dir("com.wasmnest.nonexistent".to_string()))
        .unwrap_err();
    assert!(
        err.contains("plugin not found"),
        "未知插件必须显性报错，got: {err}"
    );
}
