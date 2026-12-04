//! WASM 内核（wasmnest-wasm-core）——插件系统微内核整核（可复用 crate）
//!
//! 桌面端 `wasm_core` 整核抽出（.scratch/2026-10-06-wasm-core-whole-crate/spec.md）：
//! 插件核心机制（`manager` / `security` / `host_api` / `bus` / `config` / `monitor` /
//! `permission` / `runtime_util` / `intercall` / `storage`）+ 引擎面（`db` /
//! `system`）从 bin crate 整体迁出，任何 Tauri 宿主可直接 path 依赖本 crate
//! 获得插件机制。（原 `enums` 引擎面垫片与 `utils/auth` 连接身份垫片均已随
//! 无消费者整体退役：线协议真源在 SDK `wasmnest-plugin-api::wire`，连接身份
//! 真源在 `wasmnest-server-base`，2026-10-10。）
//!
//! 本模块是唯一组合点：
//!
//! - [`config`]：配置模块（core-config）——Engine/Store 运行参数
//! - [`monitor`]：监控模块（core-monitor）——运行时指标埋点
//! - [`security`]：安全模块（core-security）——资源授权框架
//! - [`manager`]：插件管理模块（core-plugin-manager）——加载/注册/生命周期/运行时
//! - [`bus`]：消息总线模块（core-bus）——插件间 topic 消息
//! - [`host_api`]：宿主对外接口模块（core-host-api）——宿主向插件（`host-*` 原语）
//!   与前端（Tauri 命令桥）提供的能力面
//! - [`runtime_util`]：异步桥基础设施（core-runtime-util）——同步↔异步桥与 ambient
//!   runtime，中立层（`manager` / `host_api` / `security` 皆可依赖，其自身零兄弟依赖）
//!
//! 模块间协作只经本 facade 再导出或 trait 注入（如 [`bus::MessageDispatcher`]），
//! 禁止新增横向耦合；[`permission`] 为共享词汇（wasmnest-plugin-api 再导出），
//! 所有模块可用。
//!
//! # 形态与绑定（runtime-single-form 终态，2026-10-13）
//!
//! 内核**只有一份机制、一份运行时壳**（无 common/bare 之分），端差异全部由宿主组装：
//!
//! ```text
//! 宿主层（wasmnest-{desktop,mobile}/src-tauri/src/plugin/*）
//!   各端完整 world 的 bindgen + 各域 `Host` impl（`HostModule` 自报汇入同一 Linker）
//!   + 导出调用契约（GuestEventDispatcher 注入）+ ABI 支持版本（AbiPolicy 注入）
//!         ↓ 消费本 crate 的纯机制 + 统一运行时壳（Engine/Linker/Store/导出调用骨架）
//! wasm-core（wasmnest-wasm-core）
//!   机制核心 + core.wit 机制绑定层（manager/runtime/core_binding.rs，10 import +
//!   3 必选导出；业务能力交集由各端 caps 消费能力域 crate 的 `wit/<domain>.wit`）
//!         ↑ cap 与端差异由各端 `HostModule` 自报汇入同一个 Linker
//! SDK 层（plugin-sdk-{desktop,mobile}）
//!   compose.json 各自组合 core + 各自 cap 分片；ABI 各端独立演进（38 / 21）
//! ```
//!
//! 三条边界（真源见仓内设计记录）：
//!
//! - **内核零 WIT 绑定，唯一例外是 core 交集**：`manager/runtime/core_binding.rs`
//!   绑 `wit/core.wit` 的 `world core`；cap / 端扩展 interface 的 `Host` impl 一律
//!   在各端宿主（桌面 `src-tauri/src/plugin/*.rs` 自带 bindgen；移动
//!   `src-tauri/src/plugin/host_domains/` 域逻辑与 `Host` impl 同处）。
//! - **ABI 版本 / 形态检查参数化**（`AbiPolicy`，宿主装配时注入）：wasm-core
//!   提供统一基础 ABI（core.wit），真正 ABI（含版本上限与 abi-form 要求）是宿主
//!   组装各自 SDK WIT 后的产物——版本常量（38 / 21）不在内核。
//! - **WASI 面是双端共享机制**（[`manager::runtime::wasi`] + `CoreConfig::wasi`），
//!   不是形态差异轴：默认双端全开，开 / 关走外部配置（为将来 worker 类别插件双端
//!   都要跑 wasm 预备）。
//! - **契约零合并**：双端 `compose.json` 保持各自 cap 分片组合，ABI 38 / 21 各自
//!   演进（各端 ABI 独立演进的既定口径维持不撤销）。

// 形态互斥守卫已随单形态（2026-10-13，.scratch/2026-10-13-runtime-single-form）退役：
// 原守卫防 `common` / `bare` 两套装配树双开（同名运行时类型冲突）；两壳已合并为
// 唯一运行时（WasmRuntime / LoadedWasmPlugin / EngineSetup），`common-host` /
// `bare-host` feature 一并删除，互斥语义不复存在。
//
// 端差异（cap 域 / 权限门 / 事件词汇 / ABI 版本）全部经宿主侧表达：`HostModule`
// 自报（linker 装配）、`GuestEventDispatcher` 注入（events 导出契约）、`AbiPolicy`
// 注入（ABI 版本上限）——wasm-core 内零端名、零端常量。

pub mod app_update;
pub mod bus;
pub mod config;
/// 契约包名单点派生：导出名 / 接口全名的版本后缀由
/// `wasmnest-contract` crate 经本模块集中注入，消费点只传接口名 + 函数名
pub mod contract;
/// crate 边界锁共享面：拆分产物登记表 + 扫描根单一事源上提本 crate
///
/// 常编译（非 `#[cfg(test)]`）：lib 侧 `server/crate_boundary_lock.rs` 在**非 test
/// 构建**里也要经 `wasmnest_wasm_core::crate_boundary_lock` 取 `SPLIT_CRATES` 登记表
/// （lib → crate 单向引用，拆分收口后 lib 的 `cargo check` / 全量断言都依赖它）。
pub mod crate_boundary_lock;
/// 引擎面：宿主主库（schema.sql 单一事实源，机制与真源同侧）
pub mod db;
/// 宿主对外接口模块：WASM 宿主能力实现（host-* 原语，权限校验 + 宿主服务调用，
/// 由 `manager::runtime::core_binding` 的 core 交集绑定逐接口调用）+ 前端 Tauri
/// 命令桥（api_bridge，权限校验后执行操作）。
/// 绑定归位后：cap 与端扩展 interface 的 `Host` impl 全在各自宿主，
/// 内核只留 core 交集实现体；本目录留内核者多为「机制执行本体 + 端口词汇 + 单元
/// 执行器」，它们的消费者一半在内核（任务引擎 / 单元）、一半在宿主 WIT impl。
/// 端口词汇 `host_api::ports` 与统一上下文 `host_api::context` 双端常编译；
/// `sql_guard` 垫片与 `bare_context` 均已退役；`http_engine` 已
/// 上移能力域 crate（见 `host_api.rs` 模块头分叉段落）。
pub mod host_api;
/// 宿主→插件互调客户端（中立层，从 `utils/auth/auth_center.rs` 上提）：
/// JSON-RPC 2.0 over host-bus 的通用发起端 + 请求 id 分配。
/// 本客户端模块为桌面专属装配面（`desktop-assembly`）；互调回复道编排
/// `host_api::api` 双端常编译，移动宿主经 `desktop-compat` 域转发同一份编排。
#[cfg(feature = "desktop-assembly")]
pub mod intercall;
pub mod manager;
/// 插件清单 / 状态 / 贡献 / 角色词汇的中性层：机制层不直接依赖
/// 任一 SDK crate，双端绑定层在入口/出口经 JSON 往返转换
pub mod manifest;
pub mod monitor;
pub mod permission;
/// 异步桥基础设施：`manager` / `host_api` / `security` 共用的中立层，
/// 自身不依赖任何 wasm_core 兄弟模块
pub mod runtime_util;
pub mod security;
/// 插件存储中立层（原 manager/storage.rs 下沉）：`security` / `host_api` /
/// `manager` 皆可引用，自身只依赖 `crate::db`
pub mod storage;
/// 引擎级配置 / 文件定位（lib 的 `system.rs` 组合根经垫片零改动引用；进程创建垫片已随无消费者退役）
pub mod system;
/// 测试基建（常编译公开，lib / 宿主测试消费）。
/// 两个宿主消费面：桌面（`desktop-assembly`）与移动（`test-support`；模块名 `bare`
/// 是 fork 期历史名）——运行时单形态（2026-10-13）后二者共用统一运行时壳，
/// 仅夹具与转发面按消费方分侧，详见 `test_support.rs` 模块头。
#[cfg(any(feature = "desktop-assembly", feature = "test-support"))]
pub mod test_support;

// ==================== 桌面专属装配面（desktop-assembly） ====================

// 宿主上下文注册表（fork 迁入的 `host_context_registry`）已删除：它唯一的消费者是
// mdns adapter 的旧零大小形态，adapter 迁宿主后已无任何调用点——留着只会让「装配
// 单入口」纪律显得还有第二处。域 adapter 侧取上下文一律经
// `wasmnest_host_kit::ports::downcast_host`（宿主 adapter 自持 `Arc<dyn HostPorts>`，
// 见 `host_api/context.rs` 说明）。
// 终端输出流网关（fork 迁入的 `terminal_stream_gateway`）已迁移动宿主：它是
// `host-terminal-stream` 这一**移动独有 interface** 的机制（移动独有域整面住宿主），
// 内核不该带端词汇——真源 = `移动宿主 src-tauri/src/plugin/terminal_stream.rs`
// （网关 + WIT layer 同处）。
/// 错误类型垫片：双端 AppError 真源统一到
/// `wasmnest-server-base::error`（fork 自持 error.rs 退役）。移动装配面迁入文件
/// 的 `crate::error::` 路径经此零改动解析；桌面侧经文件尾 `pub use` 的路径不变。
pub mod error {
    pub use wasmnest_server_base::error::*;

    /// rusqlite 错误 → `AppError::Database` 的边界映射（2026-11-08，P0 默认形态依赖边界）
    ///
    /// `AppError::Database` 不再携带 `rusqlite::Error`（那一个变体把 bundled SQLite
    /// 钉进了地基层的默认依赖树）。DB 调用点仍照旧用 `?`——只是经 [`DbResultExt`]
    /// 显式标注「这里是 DB 边界」，文案与 envelope 语义（落 `host.internal`）不变。
    pub(crate) fn db_error(err: rusqlite::Error) -> AppError {
        AppError::Database(err.to_string())
    }

    /// `Result<T, rusqlite::Error>` → `crate::Result<T>` 的边界适配
    ///
    /// 用法：`stmt.query_map(...).db()?` / `row.db()?` / `conn.execute(...).db()?`。
    /// 孤儿规则禁止下游为 `AppError` 补写 `From<rusqlite::Error>`，故用扩展 trait
    /// 在边界处显式转换，而不是把 SQLite 依赖反向塞回地基层。
    pub(crate) trait DbResultExt<T> {
        /// 把 rusqlite 错误映射为 `AppError::Database`
        fn db(self) -> Result<T>;
    }

    impl<T> DbResultExt<T> for std::result::Result<T, rusqlite::Error> {
        fn db(self) -> Result<T> {
            self.map_err(db_error)
        }
    }
}

// ==================== Facade 再导出 ====================
// 外部消费方（Tauri 命令层、system、peer 等）只经 facade 引用，
// 不感知模块内部结构

pub use bus::{BusMessageHandler, MessageBus};
#[cfg(feature = "desktop-assembly")]
pub use manager::host;
#[cfg(feature = "desktop-assembly")]
pub use manager::host::api_bridge;
#[cfg(feature = "desktop-assembly")]
pub use manager::host::PluginHost;
// 引擎定制面（wasmtime-engine-config A+B）：第三方宿主写 `EngineCustomizer`
// 钩子时需要命名 `wasmtime::Config`，经此再导出即可，不必自己加 wasmtime
// 依赖（双端锁版：版本只在本 crate 锁一处）
#[cfg(feature = "desktop-assembly")]
pub use manager::runtime::{EngineCustomizer, EngineSetup};
#[cfg(all(debug_assertions, feature = "desktop-assembly"))]
pub use manager::watcher;
pub use security::fs_auth::FsAuthChecker;
pub use storage::PluginStorage;
/// wasmtime 再导出（宿主定制钩子面；版本与本 crate 依赖同源）
pub use wasmtime;

// 引擎级错误类型（真源 wasmnest-server-base，本 crate 与 lib 共用同一份；
// lib 侧 `system/error.rs` 垫片经 `pub use wasmnest_wasm_core` 路径不变）
pub use wasmnest_server_base::error::{AppError, Result};

// ==================== 测试 ====================

#[cfg(test)]
mod manifest_type_tests;

#[cfg(test)]
mod backflow_lock_tests;
