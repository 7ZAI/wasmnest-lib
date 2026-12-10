//! 测试基建（本 crate 测试与宿主 test-support 消费面；生产编译面不包含）。
//!
//! ## 两个消费面（**测试面**分叉，不是运行时形态）
//!
//! 单形态（2026-10-13）后运行时无 common/bare 之分，但测试基建按**宿主消费面**
//! 分两个子模块——两侧消费的夹具与转发面不同，合并会造出一个谁都不用的超集：
//!
//! - **桌面宿主消费面**（`desktop-assembly`）：[`common`] —— setup_wasm_runtime /
//!   build_host_ctx_at / TestInstanceDispatcher / SDK 夹具字节读取…
//! - **移动宿主消费面**（`test-support`）：[`bare`]（**历史模块名**：fork 期的
//!   形态词，运行时单形态后仅指「移动 `src-tauri` 测试面」）—— MockPorts /
//!   夹具组件构建器 / mock_plugin_ws / build_component_state…，内部引用已改指
//!   统一运行时壳（`LoadedWasmPlugin` / 统一 `add_to_linker`）。
//!
//! 两子模块各由一侧宿主测试编译（桌面宿主开默认 features、移动宿主
//! `default-features = false` + dev-deps `test-support`）；**两侧都用的符号只在本
//! 模块定义一份**——第二份副本是第二真源，改动时会静默漂移。
//!
//! ## 编译面
//!
//! 本模块与两个子模块都是**测试基建**：生产源码零消费者（唯一引用点是
//! `host_api::install_capability_domain_ports` 的 `#[cfg(test)]` 分支）。
//!
//! 门控是 `cfg(any(test, feature = "test-support"))`（见 `lib.rs`）：本 crate 自己的
//! 测试构建（`cfg(test)`）与宿主测试面（宿主在 `[dev-dependencies]` 打开
//! `test-support`，测试构建里 cargo 合并 dev 依赖的 feature）才编译它；默认形态
//! （`desktop-assembly`）的**生产编译面不带测试基建**。子模块仍按消费面分侧：
//! `common` 要 `desktop-assembly`，`bare` / `bare_runtime` 要 `test-support`。
//!
//! `storage::memory` 与本模块同门控（两侧必须一起收窄，只改一处会让某一侧测试面
//! 断链）；两个宿主的非测试代码不引用这里的符号（收窄前已逐侧核对）。
//!
//! ## 运行时夹具的三种供给
//!
//! - 桌面装配（`desktop-assembly`）：完整夹具 [`desktop_runtime`]（原 `common`）；
//! - 纯 `test-support`（移动面）：最小夹具 [`runtime_setup`]（同一条构造链，不装桌面面专属端口）；
//! - 两 feature 同时开：`common` 面优先（宿主侧 dev-dep 组合形态），`runtime_setup`
//!   不再导出同名符号，避免两份入口并存。

#[cfg(feature = "desktop-assembly")]
mod common;

// 桌面面的通用符号（`setup_wasm_runtime` 一族 / `TestInstanceDispatcher` / 属主转发面 /
// 认证中心闸门…）
#[cfg(feature = "desktop-assembly")]
pub use common::{
    aot_cache_key, capture, hold_registry_desk, host_owner_cleanup_skipped, instance_call_model,
    instance_shutdown, lock_auth_center_desk, owner_queue_cap, plugin_db_root, registry_gate,
    reset, session_plugin_db_guard, setup_wasm_runtime, setup_wasm_runtime_with_config,
    setup_wasm_runtime_with_parts, setup_wasm_runtime_with_setup, spawn_test_owner,
    AuthCenterCaptureHandler, OwnerFailureSink, OwnerStatsSnapshot, ShutdownReport,
    TestInstanceDispatcher, TestOwnerHandle,
};

// 内核测试二进制的域端口替身（crate 内可见；`common` 模块本身私有）
#[cfg(all(test, feature = "desktop-assembly"))]
pub(crate) use common::kernel_test_domain_ports;

// 纯移动面：仅在桌面装配缺席时补运行时夹具
#[cfg(all(feature = "test-support", not(feature = "desktop-assembly")))]
mod bare_runtime;

#[cfg(all(feature = "test-support", not(feature = "desktop-assembly")))]
pub use bare_runtime::{
    setup_wasm_runtime, setup_wasm_runtime_with_config, setup_wasm_runtime_with_setup,
};

#[cfg(feature = "test-support")]
pub mod bare;

#[cfg(feature = "test-support")]
pub use bare::{
    build_component_linker, build_component_state, build_component_state_with_ctx, build_host_ctx,
    build_host_ctx_with, mock_plugin_ws, probe_wasi_p2_reregistration, setup_headless_runtime,
    setup_headless_runtime_with_abi, setup_headless_runtime_with_config, test_engine, MockPorts,
    SYSTEM_PLUGIN_ID,
};

// ==================== 两消费面共享符号（单点定义） ====================

/// 测试用插件 ID（宿主主库表前缀校验依赖它）
///
/// `manager/host.rs` 内联测试模块另有同值自持常量（模块树不同，互不引用）。
pub const TEST_PLUGIN_ID: &str = "com.wasmnest.test";

/// 取插件实例的裸 Store / Instance（燃料注入、limiter 记账、导出直调断言用）
///
/// 壳内 `raw_store` 是 `pub(crate)`；宿主集成测试链的是**不带 `cfg(test)`** 的
/// lib（`#[cfg(test)]` 项等价于不可达），本转发面是宿主测试唯一可达路径
/// （与 [`runtime_engine`] 同章程）。
pub fn plugin_raw_store(
    plugin: &mut crate::runtime::LoadedWasmPlugin,
) -> (
    &mut wasmtime::Store<crate::runtime::WasmPluginState>,
    &wasmtime::component::Instance,
) {
    plugin.raw_store()
}

/// 运行时 Engine 转发（统一壳 `engine()` 是 pub(crate)，跨 crate 消费经此面）
///
/// 引擎生效配置断言用（`Config` 不可回读，`Engine` 才完整）；无条件
/// （desktop-assembly 与 test-support 两消费面都编译）——两侧宿主测试共用同一
/// 转发面。
pub fn runtime_engine(runtime: &crate::runtime::WasmRuntime) -> &wasmtime::Engine {
    runtime.engine()
}

// ==================== 说明：应用仓读取已全部归位平台仓 ====================
//
// 能力仓测试**不读应用仓任何目录**：曾在此的 `apps_root` / `app_dir` resolver 随
// 其消费者（bedcode 桌面 manifest 清单 / 移动插件构建）一并迁平台仓测试面
// （桌面 `src-tauri/tests/support/app_paths.rs` 与移动测试同名 helper）。
// 能力仓夹具已自持（`fixtures/*` 绑定本 crate `wit/core.wit`），无需外部路径。
