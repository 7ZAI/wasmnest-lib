//! 纯移动面（`test-support`，**不开** `desktop-assembly`）的运行时夹具。
//!
//! ## 为什么存在
//!
//! 桌面装配面（`desktop-assembly`）的完整夹具住 `test_support::common`
//! （`setup_wasm_runtime` 一族：能力域端口装配、属主转发面、SDK 夹具构建器…），
//! 那些面只在桌面装配下编译。纯移动形态（`--no-default-features --features
//! test-support`）的测试只需要「一个可实例化 guest 的无头运行时 + 上下文」，
//! 于是这里只保留那条链的最小形态——与 `common::setup_wasm_runtime` **同一套
//! 构造入口**（`WasmRuntime::with_setup` → `WasmHostContext::new` → 任务引擎 /
//! 单元执行器 / worker 调度器两阶段注入），不复制任何安全判定或端口装配逻辑。
//!
//! 与桌面面的差异（有意为之，不是缺口）：
//!
//! - 不调用 `host_api::install_capability_domain_ports`：它本身只在
//!   `desktop-assembly` 下编译（宿主自报的能力域 adapter 只有桌面面装配）；
//! - 不注入 `GuestEvents` / AOT 缓存目录（与桌面面一样保持 `UnwiredGuestEvents`
//!   的 fail-visible 缺省）；
//! - 默认授予表与桌面面一致（域入口权限门的用例需要同一前提）。
//!
//! 需要真实 SQLite 私有库或宿主事件投递的用例仍走 `setup_wasm_runtime_with_parts`
//! （桌面面）；纯移动形态的用例只验证与端无关的机制。

use std::sync::Arc;

use wasmnest_host_api_core::plugin_db::UnavailablePluginDbFactory;
use wasmnest_host_api_core::settings::MemorySettingsStore;

use crate::config::CoreConfig;
use crate::host_api::context::{HostStorageParts, WasmHostContext};
use crate::manager::runtime::{EngineSetup, WasmRuntime};
use crate::permission::PermissionManager;

/// 与桌面面夹具同一份默认授予表（域函数入口有权限门的那些位）
fn default_grants() -> &'static [&'static str] {
    &[
        "storage",
        "broadcast",
        "terminal:input",
        "terminal:output",
        "session:read",
        "fs:read",
        "fs:write",
        "ui:sidebar",
        "notify",
    ]
}

/// 无头运行时 + 上下文（纯移动面最小装配）
pub fn setup_wasm_runtime() -> (WasmRuntime, Arc<WasmHostContext>) {
    setup_wasm_runtime_with_config(CoreConfig::default())
}

/// 以指定内核配置构建无头运行时（引擎配置用例用）
pub fn setup_wasm_runtime_with_config(
    core_config: CoreConfig,
) -> (WasmRuntime, Arc<WasmHostContext>) {
    setup_wasm_runtime_with_setup(EngineSetup::new(core_config))
}

/// 以完整引擎装配输入构建无头运行时（与桌面面同一条装配路径）
pub fn setup_wasm_runtime_with_setup(setup: EngineSetup) -> (WasmRuntime, Arc<WasmHostContext>) {
    let parts = HostStorageParts {
        storage: crate::storage::PluginStorage::test_storage(),
        settings: Arc::new(MemorySettingsStore::default()),
        secrets: Arc::new(wasmnest_host_api_core::secrets::MemorySecretsStore::default()),
        plugin_db_factory: Arc::new(UnavailablePluginDbFactory),
        plugin_db_root: Some(std::env::temp_dir()),
        events: None,
        prompts: None,
        paths: Arc::new(crate::host_api::ports::UnimplementedHostPaths),
    };
    let setup = setup
        .with_paths(parts.paths.clone())
        .with_prompts(parts.prompts.clone());

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async {
        let storage = parts.storage.clone();
        let permission = Arc::new(PermissionManager::new());
        permission.grant_permissions(
            crate::test_support::TEST_PLUGIN_ID,
            &default_grants()
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        );

        let message_bus = Arc::new(crate::bus::MessageBus::new());
        let mut wasm_runtime =
            WasmRuntime::with_setup(storage.clone(), setup).expect("wasm runtime setup");
        wasm_runtime.aot_cache_dir =
            Some(std::env::temp_dir().join(format!("wasmnest_aot_{}", std::process::id())));

        let host_ctx = Arc::new(WasmHostContext::new(
            parts,
            permission,
            wasm_runtime.fs_auth().clone(),
            message_bus,
            Arc::new(crate::manager::capability::CapabilityRegistry::new()),
        ));

        // 任务引擎（`CoreTaskEngine`）与单元执行器注册表（`manager::task`）都属桌面
        // 装配面模块，纯移动形态不装——与生产移动宿主一致：相关入口在未装配时
        // 显性报错，不伪造执行器。worker 调度器是双端机制，两阶段注入与桌面面同构。
        host_ctx.set_worker_scheduler(wasm_runtime.workers().clone());

        (wasm_runtime, host_ctx)
    })
}
