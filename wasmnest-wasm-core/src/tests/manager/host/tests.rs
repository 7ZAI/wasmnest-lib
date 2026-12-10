//! 单元测试面（从 `host.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`manager::host::tests`）；各域测试文件仍在
//! `tests/` 目录内，经 `use super::*` 继承本模块的导入。
use super::*;
use crate::bus::{MessageBus, MessageDispatcher};
use crate::host_api::context::PluginServices;
use crate::manifest::{PluginContributes, PluginManifest, PluginType};
use crate::system::config::AppConfig;
use serde_json::json;
use std::path::PathBuf;

/// 测试用插件 ID（非 WASM 插件）
const TEST_PLUGIN_ID: &str = "com.wasmnest.test";
// 组件形态 WASM 夹具 id（`com.wasmnest.sdk-test`，原 TEST_WASM_PLUGIN_ID）
// 夹具用例迁宿主一并删除——宿主 `src-tauri/tests/support/mod.rs` 自持同值常量。

// 用例与脚手架按域拆分（第 7 项的既定分工）：内联块只留 imports / 测试常量 / 子模块声明。
// 模块树 `host::tests::<文件>` 与内联形态等价；各域文件经 `use super::*;` 拿到宿主项
// 与测试常量，跨文件复用的脚手架另按需显式引入（顶层项已标 `pub(super)`）。
#[path = "tests/approval_test.rs"]
mod approval_test;
#[path = "tests/boot_order_lock.rs"]
mod boot_order_lock;
#[path = "tests/commands_test.rs"]
mod commands_test;
#[path = "tests/contributions_test.rs"]
mod contributions_test;
#[path = "tests/guest_lifecycle_gate_test.rs"]
mod guest_lifecycle_gate_test;
#[path = "tests/host_api_test.rs"]
mod host_api_test;
#[path = "tests/instance_call_model_test.rs"]
mod instance_call_model_test;
// l2_gating_test（L2 反向依赖红线锁）已迁桌面宿主测试面
// （`src-tauri/tests/l2_gating_lock.rs`）——它扫宿主源码，属平台侧判据。
#[path = "tests/lifecycle_test.rs"]
mod lifecycle_test;
#[path = "tests/runtime_preauth_test.rs"]
mod runtime_preauth_test;
#[path = "tests/scaffold.rs"]
mod scaffold;
#[path = "tests/scan_dedup_test.rs"]
mod scan_dedup_test;
#[path = "tests/wasm_flow_test.rs"]
mod wasm_flow_test;
#[path = "tests/worker_dispatch_test.rs"]
mod worker_dispatch_test;

// ==================== 跨模块共用的测试夹具 ====================

/// 测试用持久化装配面：真实 SQLite KV / 账本 / 设置项 + SQLite 私有库工厂
///
/// 核心生产代码不再认识 SQLite；需要真实 SQL 语义的装配/闭环用例经本助手注入
/// （dev-dependency 侧实现，`provider_boundary_lock` 不扫 dev 构建）。
#[cfg(all(test, feature = "desktop-assembly"))]
pub(crate) fn sqlite_test_parts(
    db: Arc<std::sync::Mutex<wasmnest_host_sqlite::Database>>,
    plugin_db_root: std::path::PathBuf,
) -> crate::host_api::context::HostStorageParts {
    use crate::host_api::context::HostStorageParts;
    use crate::storage::PluginStorage;
    use wasmnest_host_sqlite::{
        SqliteAuthLedger, SqliteKvRepository, SqlitePluginDbFactory, SqliteSettingsStore,
    };

    HostStorageParts {
        storage: Arc::new(PluginStorage::from_ports(
            Arc::new(SqliteKvRepository::new(db.clone())),
            Arc::new(SqliteAuthLedger::new(db.clone())),
        )),
        settings: Arc::new(SqliteSettingsStore::new(db.clone())),
        secrets: Arc::new(wasmnest_host_sqlite::SqliteSecretsStore::new(db)),
        plugin_db_factory: Arc::new(SqlitePluginDbFactory::new()),
        plugin_db_root: Some(plugin_db_root),
        events: None,
        prompts: None,
        paths: Arc::new(crate::host_api::ports::UnimplementedHostPaths),
    }
}
