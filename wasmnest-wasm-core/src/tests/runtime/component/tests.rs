use super::*;
// 复用 host_api 测试基建（`crate::host_api::tests` 为 pub(super)，同子树可访问）
use crate::host_api::grant_permissions;
use crate::host_api::tests::build_host_ctx;

/// 造一个**已装配 sqlite 域端口**的无头上下文
///
/// 构建测试引擎：**直接走生产构建函数**（`engine::build_engine_config` +
/// 编译期默认 `CoreConfig`），不再在测试里手工重摆一遍 fuel / backtrace /
/// 内存预留——手工副本会与生产配置漂移（历史上移动形态就因为各钉一份字面量
/// 而漏掉了 debug 放大倍率与 backtrace 帧数），且 `Store::set_fuel` 在
/// consume_fuel 未开启时会在实例化直接报错，trap 错误串形态也会与生产不一致。
fn test_engine() -> wasmtime::Engine {
    let core_config = crate::config::CoreConfig::default();
    let config = engine::build_engine_config(&core_config, crate::config::plugin_debug_mode());
    wasmtime::Engine::new(&config).expect("create test engine")
}

// 组件往返用例与 `build_test_component` 构建器已迁桌面宿主
// `src-tauri/tests/{component_e2e,engine_e2e}.rs`（wasm-core 不再持全 world
// 绑定 ⇒ 本测试二进制无法实例化 SDK 夹具）；夹具构建由桌面宿主
// `src-tauri/tests/fixture_keeper.rs` 负责（夹具构建器随夹具 crate
// 归位平台仓，内核只持自持夹具 `fixtures/*`）。

// ==================== 分片测试（common/component/tests/） ====================
//
// 自本文件的 `mod tests` 拆出（共享脚手架在 `mod tests`，经 `use super::*` 可见）：
// - whitelist.rs：能力模块白名单双向校验 + 描述符零产品名词锁
// - linker.rs：add_to_linker 注册闭环 + 组件完整往返
// - preopen.rs：WASI 预打开目录解析与 build_ctx 装配（实现真源已在核心
//   `manager/runtime/wasi.rs`；文件留此处仅为复用本模块脚手架）
// - stale_hint.rs：旧 SDK 产物实例化失败的 ABI 版本重建指引判据
#[path = "tests/linker.rs"]
mod linker;
#[path = "tests/preopen.rs"]
mod preopen;
#[path = "tests/stale_hint.rs"]
mod stale_hint;
#[path = "tests/whitelist.rs"]
mod whitelist;
