//! 单元测试面（从 `host_api.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`host_api::tests`），跨模块引用（`manager` 侧用例
//! 经 `crate::host_api::tests::build_host_ctx`）不变。
use super::*;
use crate::bus::MessageBus;
use crate::host_api::context::HostStorageParts;
use crate::permission::PermissionManager;
use crate::security::fs_auth::FsAuthChecker;
use crate::storage::PluginStorage;
use std::sync::Arc;
use wasmnest_host_api_core::plugin_db::UnavailablePluginDbFactory;
use wasmnest_host_api_core::settings::MemorySettingsStore;

/// 无头持久化装配面：内存 KV / 账本 / 设置项 + fail-visible 私有库工厂
pub(crate) fn memory_parts() -> HostStorageParts {
    HostStorageParts {
        storage: PluginStorage::test_storage(),
        settings: Arc::new(MemorySettingsStore::default()),
        secrets: Arc::new(wasmnest_host_api_core::secrets::MemorySecretsStore::default()),
        plugin_db_factory: Arc::new(UnavailablePluginDbFactory),
        plugin_db_root: Some(std::env::temp_dir()),
        events: None,
        prompts: None,
        paths: Arc::new(crate::host_api::ports::UnimplementedHostPaths),
    }
}

/// 构造全内存、无头（AppHandle=None）的宿主上下文
///
/// 与 `test_support::setup_wasm_runtime` 等价，但不创建 WasmRuntime：
/// 测试只验证宿主能力实现本身，不加载 wasm 组件（免 wasmtime 依赖）
pub(crate) fn build_host_ctx() -> Arc<WasmHostContext> {
    let parts = memory_parts();
    let storage = parts.storage.clone();
    let permission = Arc::new(PermissionManager::new());
    let fs_auth = Arc::new(FsAuthChecker::new(storage, None, Vec::new()));
    let message_bus = Arc::new(MessageBus::new());
    Arc::new(WasmHostContext::new(
        parts,
        permission,
        fs_auth,
        message_bus,
        crate::manager::capability::tests::test_registry(),
    ))
}

/// 构造**端口装配面**（`new_headless` → `new_with_ports`）的全内存无头上下文——
/// 移动宿主的 `PluginManager` 与无头夹具都走这条构造链
///
/// 与 [`build_host_ctx`]（桌面装配面 `WasmHostContext::new`）**成对存在**：
/// 两个构造器必须注册同一批安全仲裁器——真机实证（2026-08 起的 mobile
/// fs 恒拒、2026-10-15 ai-chatbox SIGILL 崩溃链）就是漏了 `new_with_ports`
/// 一侧的注册；缺本夹具时那条路径在 wasm-core 自身测试里无人看守。
pub(crate) fn build_ports_host_ctx() -> Arc<WasmHostContext> {
    let parts = memory_parts();
    let storage = parts.storage.clone();
    let fs_auth = Arc::new(FsAuthChecker::new(storage, None, Vec::new()));
    let message_bus = Arc::new(MessageBus::new());
    let status_reporter: Arc<dyn Fn(&str, &str) + Send + Sync> = Arc::new(|_, _| {});
    Arc::new(WasmHostContext::new_headless(
        parts,
        fs_auth,
        message_bus,
        status_reporter,
    ))
}

// 权限词汇的跨仓漂移锁（真源 ↔ SDK 生成物 ↔ 宿主门禁落点）已随三仓拆分
// 迁测试仓：`wasmnest-test/cross-end-tests/tests/permission_vocabulary_lock.rs`。
// 原 `generated_vocabulary_know` 的单点断言（读平台 SDK 生成物）由该锁的
// 「全集合相等」整体覆盖，能力仓不再读平台文件。

// ==================== check_permission ====================

/// 已授权插件：校验通过
#[test]
fn check_permission_granted_returns_true() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, "p1", &[crate::permission::PERMISSION_STORAGE]);
    assert!(check_permission(ctx.as_ref(), "p1", "storage", "host_test"));
}

/// 从未授权的插件：一律拒绝（grant 前 storage 也拿不到）
#[test]
fn check_permission_ungranted_plugin_rejected() {
    let ctx = build_host_ctx();
    assert!(!check_permission(
        ctx.as_ref(),
        "p1",
        "storage",
        "host_test"
    ));
}

/// 授权了 A 权限但请求 B 权限：拒绝（权限粒度隔离）
#[test]
fn check_permission_wrong_permission_rejected() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, "p1", &[crate::permission::PERMISSION_STORAGE]);
    assert!(!check_permission(
        ctx.as_ref(),
        "p1",
        "fs:read",
        "host_test"
    ));
}
