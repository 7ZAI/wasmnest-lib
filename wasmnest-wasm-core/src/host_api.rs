//! WASM 宿主能力实现层（Component Model 绑定调用）
//!
//! 迁移阶段 C 后宿主能力只剩 Component Model 一种形态：
//! 本模块提供宿主能力的功能域实现（权限校验 + 宿主服务调用），
//! 由 `runtime::core_binding` 的 Host trait 绑定逐接口调用（桌面
//! cap 与移动独有域的 WIT impl 在各自宿主侧，均经 `HostModule` 自报汇入 linker）。
//!
//! 各功能域与 SDK `host/*` trait 一一对应（仍在内核者）：
//! api / auth_center / bus / config / database / events（交集 emit）/ fs（交集 6 +
//! 桌面扩展三函数实现本体）/ log / platform（交集 pick-*）/
//! sqlite* / status / storage / unit_executor / wsl_path / wsl_fs
//! （`wsl_path`：WSL UNC 形态判定 / 解析，全平台常编译；`wsl_fs`：Windows 专属
//! `wsl.exe` 桥接，非 Windows 目标编译为显性报错 stub；`system::wsl`——WSL
//! 发行版列举——已随桌面扩展迁宿主）
//!
//! **已迁宿主侧的能力域 adapter 不再在本目录**（wasm-core 纯净性收口时）：
//! pty / mdns / peer / ws / http 的端口 adapter 落各端宿主的 `plugin/<domain>.rs`
//! （HTTP 任务执行器同样在宿主），auth / crypto / task / process / app / timer /
//! connection 亦已整体迁出（整域：
//! WIT impl + 域函数 + 单测随域走宿主）与 host-api-call 的 **WIT impl**（薄转发；
//! 回复道编排是内核互调机制——`intercall` / `auth_center` / `call_plugin_api_host`
//! 消费，与互调回复道同判据留内核）。经 host-kit 的装配自报面
//! （`expect_host_module!`；执行器另有 `submit_unit_executor!` 自报）接入本文的装配链；
//! 内核不点名任何具体能力域。mdns 五条原语的**能力路由**判据仍只有内核一份
//! （见本文 [`forward_mdns_browse`] 一族的再导出）。HTTP 任务执行器已迁宿主
//! （`src-tauri/src/plugin/http.rs`），本目录不再有 `http.rs` 模块。
//!
//! **v36 交集接口切片（批次 06）+ 2026-10-13 通知功能统一**：host-fs /
//! host-platform / host-events 各拆出桌面独有函数为新 interface（host-fs-desktop /
//! host-platform-desktop / abi-form），其 **WIT impl 落宿主**
//! `src-tauri/src/plugin/{fs,platform}.rs`（路径 B；abi-form 是 guest 导出，
//! SDK 宏与宿主 verify_abi 消费）。`notify` 本体已按功能级交集统一进共享域契约
//! `wasmnest-contract/wit/notify.wit`（实现按端住宿主 `plugin/notify.rs`）；
//! 桌面 `host-platform-desktop.pick-folders` 并入 core `host-platform.pick-folders`。
//! 本目录只留交集子集的域实现：`events` 只剩 `emit_event`；`platform` 只剩
//! `pick-files` / `pick-folders`（含 `authorize_picked` 授权链）；`fs` 的交集 6
//! 函数 + 桌面扩展三函数**实现本体**（`fs_read_dir` / `fs_canonicalize` / `fs_stat`
//! 提 pub，双消费者：内核 `FsUnitExecutor` 的 `fs.read-dir` / `fs.stat` 单元与宿主
//! WIT impl——与 `check_permission` 提 pub 同款）。
//!
//! v27（既定裁决）：**`session` 域整体退役**（`host-session` 整 interface 删除），
//! 同域内的 `lifecycle` 子模块（两条观察面注册入口）此前已降级为退役占位、
//! 随 interface 一并删除。会话事实的宿主侧出口只剩 `host-pty`（PTY 引擎）
//! 与 `host-connection`（宿主 WS 连接清单）。
//!
//! **`database` / `plugin-database` / `storage` 三域（13 条原语）留在核心**
//! ——此前的 crate 拆分曾把它们连同 SQLite 引擎搬进
//! 机制实现与机制真源不分家）。
//! 本目录的 `sqlite` 是三域共用的**端口实现**（权限门 / 库句柄 / 唯一那份
//! 同步↔异步桥 / kv 与能力路由），`sqlite_ports` 是端口 trait（可测性缝，不是架构
//! 边界），`sqlite_scaffold` 是两域共用的假端口（仅测试）。
//!
//! 历史：阶段 A/B 时本目录名为 `host_functions`，包含 core module 胶水层
//! （(ptr,len) 内存搬运 + Linker 注册）；阶段 C 已删除胶水层，仅保留实现层。

// ==================== 域子模块（上下文与端口常编译化） ====================
//
// 本目录留内核的是**机制执行本体 + 端口词汇 + 单元执行器**，不是 WIT impl。
// 桌面与移动两端绑定归位后，各域 interface 的 `Host` impl 由各自
// 宿主的 bindgen 绑定调用——桌面 `src-tauri/src/plugin/*.rs`，移动
// `移动宿主 src-tauri/src/plugin/host_domains/`（域逻辑与 `Host` impl 同处）。
// 内核侧唯一的绑定是 core 交集（`manager::runtime::core_binding`），本目录不重复。
// 移动适配面：`ports`（端口词汇，双端常编译）。`http_engine` / `sql_guard` /
// `bare_context` 三个 fork 垫片均已退役（执行本体上移能力域 crate / 零消费者 / 上下文合一）。**既定裁决**：`context`（双端唯一宿主上下文，原
// `bare_context` 已并入超集删除）与 `ports`（统一上下文 `ports`/`fs_auth` 槽的
// trait 载体）**常编译**——桌面 / 移动 / 无 feature 三态都编译。`api`（插件互调
// 回复道编排）同样常编译：桌面经 PluginHost 转发、移动经宿主自报域转发，两端消费
// 同一份编排。其余域维持桌面装配面门控（`desktop-assembly`）。
pub mod api;
#[cfg(feature = "desktop-assembly")]
pub mod auth_center;
pub(super) mod bus;
pub(super) mod config;
pub mod context;
pub(super) mod database;
pub(super) mod events;
pub(crate) mod fs;
pub(super) mod log;

pub(super) mod platform;
pub(crate) mod sqlite;
pub(crate) mod sqlite_ports;
pub(super) mod status;
pub(super) mod storage;
pub mod unit_executor;

// v36 交集接口切片：`host-fs-desktop`（桌面扩展 3 函数）的 WIT
// impl 在宿主 `src-tauri/src/plugin/fs.rs`，实现本体显式留内核作双消费者机制
// （内核 `FsUnitExecutor` 的 `fs.read-dir` / `fs.stat` 单元 + 宿主 WIT impl，与
// `check_permission` 提 pub 同款裁决）——此处显式公开三个函数供宿主经
// `wasmnest_wasm_core::host_api::fs::{fs_read_dir, fs_canonicalize, fs_stat}` 引用
// （fs 模块本体保持 `pub(crate)`，不整模块曝面）。
#[cfg(feature = "desktop-assembly")]
pub use crate::host_api::fs::{fs_canonicalize, fs_read_dir, fs_stat};
/// WSL 文件系统桥接（Windows 专属：`wsl.exe` 子进程 + 隐藏窗口）。
#[cfg(target_os = "windows")]
mod wsl_fs;
/// 非 Windows 目标：同名模块的显性报错 stub（`ErrorKind::Unsupported`）。
#[cfg(not(target_os = "windows"))]
#[path = "host_api/wsl_fs_unsupported.rs"]
mod wsl_fs;
/// WSL UNC 路径的纯字符串判定 / 解析（全平台常编译）：fs 交集原语必须先认出
/// `\\wsl$\` / `\\wsl.localhost\` 形态，才能在非 Windows 上显性拒绝而不是当普通路径。
mod wsl_path;

// ==================== 共享端口与上下文导出（双端常编译） ====================
//
// `http_engine` 已于 2026-10-10 退役（出站执行并入能力域 crate
// `wasmnest-server-http::plugin_binding::egress`；移动形态经
// `移动宿主 src-tauri/src/plugin/host_domains/http.rs` 薄转发）——宿主侧
// `plugin.rs` 的对接解释_builder 随同收口（再 re-export 会表现为「看起来能用」
// 的假入口）。
//
// **既定裁决**：`ports` 常编译（统一上下文槽位载体）；`bare_context` 已删除（并入
// `context` 超集）；`sql_guard` 垫片随迁移退役（零消费者）。

pub mod ports;
/// 宿主事件 topic 词汇（pty / ws 域事件常量与订阅 topic 构建器；双端常编译——
/// 纯数据 + 纯函数，自桌面 SDK 收口上提）
pub mod topics;
// `sql_guard` 垫片（原 `validate_sql_table_prefix` / `extract_table_names` 的落点）
// 已随迁移（单形态收口，M6）删除：主库收归（2026-10-09）后它只剩
// `column_to_json` 的一条 re-export，且**两侧均无消费者**（域实现直连共享核
// `wasmnest-host-api-core::database`）——留作垫片只会让「符号面在场」被误读为能力面。
// 统一宿主上下文再导出：fork 面路径 `crate::host_api::WasmHostContext` 零改动
// 解析（移动宿主 host_domains / test_support/bare.rs 等引用形态），
// 桌面侧同路径亦可用（context 常编译化后双端同物）
pub use context::WasmHostContext;
// ports 端口符号集过 host_api 顶层（fork host_api.rs:24 同款清单）：
// test_support/bare.rs 的 MockPorts impl / 移动 host_domains 域经此路径引用
pub use ports::{
    AuthEnginePort, ConnectionEnginePort, FsAuthGate, FsAuthOp, HostEnginePorts, HostFactsPort,
    PrimaryTarget, SafIoPort, UnimplementedHostFacts, UnimplementedPorts, WsReconnectPolicyPort,
    PORT_NOT_WIRED,
};

// ==================== 测试夹具出口 ====================

/// 三域共用假端口（`sqlite_scaffold` 内的项是 `pub(super)`，即
/// `pub(in wasm_core::host_api)`，故 `database::tests` / `storage::tests` 都够得着）
/// 桌面装配面专属（`desktop-assembly`）：假端口实现 SqlitePorts（sqlite_ports 是
/// 桌面装配面模块，既定语义边界——移动侧 db 域走内核 `core_binding` 单份实现）。
// 门控放宽到「test 构建 + 任一装配 feature」：`test-support` 单开时该模块同样参与
// 编译（`storage::tests` 是能力域路由用例，不依赖桌面装配），零 feature 形态则不编译。
#[cfg(all(test, any(feature = "desktop-assembly", feature = "test-support")))]
pub(crate) mod sqlite_scaffold;

// `test_seed_plugin_secret` 再导出已随 host-auth 域迁宿主退役：
// 种子函数与 `test_tokens` 夹具现住宿主 `src-tauri/src/{plugin/auth.rs, utils/auth/}`。

// 顶层 `grant_permissions`（常编译 pub）签名需要 WasmHostContext——
// 统一上下文经 `pub use context::WasmHostContext` 常编译再导出（见文件头），
// 本函数签名直接用该名，无需再 import。双端同源（2026-10-14 移动权限面收口）：
// 桌面与移动的判定都走本守卫 → `WasmHostContext::has_permission` → 内核
// `PermissionManager`，移动不再有 `granted_permissions` 副本。
// ==================== Shared Guards ====================

/// 统一权限守卫
///
/// 校验通过返回 true；拒绝时记录结构化日志并返回 false，调用方据此返回 Err。
/// 替换原先约 30 处重复的 check/log 三连。
/// 签名收 `&dyn PermissionScope`（接口隔离）：域函数不再依赖上帝对象。
///
/// `#[must_use]`（R-01）：裸 bool 返回值若被调用方忽略（忘记把 false 转 Err 就
/// 继续执行宿主操作）会产生编译警告——「宿主 API 入口必须消费权限判定结果」
/// 由编译器强制，而非靠 review 记得。
///
/// 拒绝日志用 `warn!`（R-08）：策略性拒绝是**预期结果**而非系统错误——不受信任
/// 插件反复探测若每探一次 error!，日志会被无限冲刷（log-DoS）；warn! 仍默认可见，
/// 但语义与「影响功能的失败」区分开。
///
/// **常编译 pub**：迁到宿主侧的域端口 adapter（首个 pty）
/// 复用同一条拒绝路径——两处各写一份会让「拒绝必须留痕」变成两份实现。
#[must_use]
pub fn check_permission(
    scope: &dyn crate::host_api::context::PermissionScope,
    plugin_id: &str,
    permission: &str,
    api: &str,
) -> bool {
    if scope.permission().check(plugin_id, permission) {
        true
    } else {
        tracing::warn!(plugin_id = %plugin_id, permission = %permission, api = %api, "permission denied");
        false
    }
}

// ==================== 宿主侧 adapter 复用面 ====================

/// host-mdns 五条原语的**能力路由**入口（宿主 adapter 用）
///
/// 路由判据（系统组件提供者优先，无提供者回落本域引擎）是内核机制——通用注册表与
/// 寻址（既定的薄壳判据），**只有这一份**；宿主侧 adapter（迁移后
/// `src-tauri/src/plugin/mdns.rs`）迁出内核后经本再导出调用，不得在宿主复制判据。
///
/// **`capability` 参数由调用方给**（取值 `wasmnest_discovery_engine::routing::CAPABILITY`）：
/// 能力名字面量的真源在该域自报的词汇里（迁移后），内核侧零字面量。
#[cfg(feature = "desktop-assembly")]
pub use crate::manager::capability::{
    forward_mdns_advertise, forward_mdns_browse, forward_mdns_is_advertising,
    forward_mdns_stop_advertise, forward_mdns_stop_browse,
};

// ==================== 能力域端口装配链（唯一入口） ====================

/// 装**全部**能力域的宿主端口——生产与每个测试夹具的**唯一**装配入口
///
/// 四域的实现已迁进**仓库根**的能力 crate，`impl Host for WasmPluginState`
/// 住在那边，只能经本 crate 的端口 trait 反取宿主实现，于是形成「开机装一次」的
/// 进程级单向装配。**漏装的后果是运行期 panic 而不是编译错**：域的 `ports()`
/// 取不到时 fail-visible 崩，且只在 guest 首次调该域原语时才触发。
///
/// **为什么必须单一入口**：装配链曾有三份拷贝（`PluginHost::new` 与两个测试
/// 夹具），mdns 一度只在生产那一份里——测试夹具漏装，于是依赖 mdns 的闭环用例
/// 只能在「别的用例恰好先装过」的同一进程里绿，单跑即崩（顺序依赖假绿）。
/// 两条来源都在本函数收口：① 仍住本 crate 的域（逐行，见下）；② **宿主自报**的
/// 域（host-kit 装配自报面——域实现迁出内核后内核不点名该域）。
///
/// 幂等：各域 `install_ports` 是 `OnceLock::set`，重复装配被忽略而非替换。
#[cfg(feature = "desktop-assembly")]
pub(crate) fn install_capability_domain_ports(
    host_ctx: &std::sync::Arc<crate::host_api::context::WasmHostContext>,
) {
    // 迁出本 crate 的域 adapter（pty / mdns / peer / ws / http）**全部**
    // 由宿主自报装配器装入：宿主在**自己的适配器文件**（`src-tauri/src/plugin/<domain>.rs`）
    // 用 `wasmnest_host_kit::submit_domain_ports_installer!` 自报，这里一次遍历装完（字典序）。
    // 本 crate 的测试二进制不链宿主 lib ⇒ 自报为空表——此时由下面的 cfg(test) 替身补位
    // （见 `test_support::kernel_test_domain_ports` 模块文档）；宿主集成测试链的是不带
    // cfg(test) 的本 crate ⇒ 该分支不存在，不会盖掉宿主装配的真端口。
    // 能力域 crate 依赖边已全部摘除（ws / http / peer）：端点登记、HTTP 任务执行器
    // 与 peer 上下文（`PeerCtx` 类型）均随各自 adapter 迁各端宿主；内核只消费
    // 中立端口（如 `wasmnest_base::ports::EndpointFrameSink`）与宿主自报结果。
    let host_ports: std::sync::Arc<dyn wasmnest_host_kit::ports::HostPorts> = host_ctx.clone();
    let installed = wasmnest_host_kit::install_domain_ports(host_ports);
    if !installed.is_empty() {
        tracing::debug!(domains = ?installed, "host-declared capability domain ports installed");
    }
    // **仅本 crate 的 lib 测试二进制**：传输端点使用面占位（WS/HTTP 已迁宿主，
    // 内核测试不再装配域端口；生命周期用例可覆盖本槽）
    #[cfg(test)]
    crate::test_support::kernel_test_domain_ports::install(host_ctx);
}

// ==================== Tests ====================

/// 为插件授予权限（manifest 授权路径的测试等价物）
///
/// **常编译 pub（wasm-core 纯净性收口后）**：原在 `#[cfg(test)] mod tests`
/// （wasm-core 内部测试可见）；lib 集成测试（task_e2e 等，独立测试二进制）
/// 看不到 cfg(test) 项，提为常编译 pub 供 `wasmnest_desktop_lib::wasm_core::
/// host_api::grant_permissions` 消费（调用点形态与原名一致，零逻辑改动）。
// 常编译（与消费它的测试代码一致）：本函数是 manifest 授权路径的测试等价物，
// 桌面宿主测试（独立 crate 的测试二进制，不参与本 crate 的 cfg(test)）经
// `wasmnest_wasm_core::host_api::grant_permissions` 消费。
pub fn grant_permissions(ctx: &WasmHostContext, plugin_id: &str, perms: &[&str]) {
    let requested: Vec<String> = perms.iter().map(|s| s.to_string()).collect();
    ctx.permission.grant_permissions(plugin_id, &requested);
}

#[cfg(test)]
pub(crate) mod tests {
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
            crate::manager::capability::test_registry(),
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
}
