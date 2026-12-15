//! 宿主上下文（host-api 消费方家园）
//!
//! `WasmHostContext`（宿主子系统引用聚合）、`HostStorageParts`（持久化装配输入）、
//! `ProcessRegistry` / `kill_process_group`（host-process 进程注册/终止，v8）原定义于
//! `crate::runtime`，迁入本模块使 host_api 消费方不再反向 import manager（机制拆分的
//! 既定方向）。
//!
//! **文件分工**：本文件 = 上下文结构 + 访问器；`context/ports.rs` = 端口 trait 集与
//! `WasmHostContext` 对它们的实现；`context/build.rs` = 三个构造器 + 两阶段注入 setter。
//! `host_api::context::*` 的既有路径全部经 `pub use` 保持不变。
//!
//! **capability 端口**：宿主上下文对 manager 的类型依赖经
//! [`CapabilityProvider`] + [`CapabilityTarget`] 两个 trait 消除——WasmHostContext
//! 持有 `Arc<dyn CapabilityProvider>`，host_api 只经 trait 消费能力路由；具体实现
//! （manager::capability 的注册表 / manager::host 的装配条目）在 manager 侧直连
//! （方向合法）。worker 调度器同款经 [`WorkerSchedulerPort`] 注入。此后本模块**不再
//! 引用任何 manager / exec 具体类型**。
//!
//! **上下文合一（已收敛）**：本模块是双端唯一宿主上下文（原移动
//! `bare_context::WasmHostContext` 已并入超集删除）。`fs_auth` 槽为**桌面原样
//! `Arc<FsAuthChecker>`**（用户新裁决 2026-10-11「wasm-core 机制全部以桌面端为准
//! 收敛一套」：fs 授权统一到桌面判定链，移动自实现已退役）——判定链 / 授权记录 /
//! 弹窗 / 策略档位单一实现在本 crate，双端共用。`first_party_dirs` 桌面由宿主
//! 注入、移动传空表（无 first-party 概念），其余语义逐字一致。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::RwLock;

// 对等网络上下文装配端口已迁桌面宿主：provider 的类型别名与 `PeerCtx` 具体
// 类型边不再住内核。桌面宿主在启动装配时登记 provider（本端句柄 + server 端口
// 装配），宿主域 adapter 自行取用；无头 / 单测的「未装配」仍由能力域口径
// （`HEADLESS_UNAVAILABLE`）显性报错。

use crate::host_api::ports::{
    EventSink, HostEnginePorts, HostFactsPort, HostPaths, PlatformPickerPort, PromptSink,
    TransportEndpointUsage,
};
use crate::permission::PermissionManager;
use crate::security::fs_auth::FsAuthChecker;
use crate::security::network_auth::NetworkAuthChecker;
use crate::storage::PluginStorage;
use wasmnest_host_api_core::plugin_archive::PluginArchiveReader;
use wasmnest_host_api_core::plugin_db::{PluginDbFactory, PluginDbHandle};
use wasmnest_host_api_core::secrets::SecretsStore;
use wasmnest_host_api_core::settings::SettingsStore;

// ==================== 子模块（端口面 / 装配面） ====================
//
// 两个子模块都是 `context` 的私有模块：端口与构造器经下面的 `pub use` 与固有 impl
// 挂在 `host_api::context::*` 既有路径上，外部不感知文件落点。

/// 装配面：三个构造器 + 两阶段注入 setter
mod build;
/// 端口面：端口 trait 集 + `WasmHostContext` 对它们的实现
mod ports;

pub(crate) use ports::HostCtxOf;
pub use ports::{
    ApiRegistryScope, BusScope, CapabilityProvider, CapabilityScope, CapabilityTarget, FsAuthScope,
    NetworkAuthScope, NoopCapabilityProvider, PermissionScope, PluginServices, ProcessScope,
    SecretsScope, SecurityScope, ServicesScope, SettingsScope, StorageScope, TaskEngine,
    WorkerSchedulerPort,
};

/// 宿主持久化装配面
///
/// 核心不再持主库连接：KV / 授权账本 / 设置项 / 插件私有库都由宿主装配后传入。
/// 四个字段**必须绑定同一份主库**（同一把锁）——KV 与授权记录的跨面原子性依赖
/// 这一点；私有库工厂独立于主库，但根目录随本端数据目录。
pub struct HostStorageParts {
    /// 插件 KV + 授权账本（同一份主库）
    pub storage: Arc<PluginStorage>,
    /// 设置项读写口（`host-config` 只读；`host-auth` 的 TTL 写侧）
    pub settings: Arc<dyn SettingsStore>,
    /// 属主密钥存储（`host-auth-center` 的 `plugin_secrets`）
    pub secrets: Arc<dyn SecretsStore>,
    /// 插件私有库工厂（布局 / 打开 / 加固 / 缓存）
    pub plugin_db_factory: Arc<dyn PluginDbFactory>,
    /// 插件私有库根目录（`root/<owner>/plugin.db`）；`None` = 未装配，取句柄即报错
    pub plugin_db_root: Option<PathBuf>,
    /// 前端事件投递口；`None` = 无头（按各调用点既有缺席语义处理）
    pub events: Option<Arc<dyn EventSink>>,
    /// 授权询问投递口；`None` = 询问层不可用（判定链拒绝）
    pub prompts: Option<Arc<dyn PromptSink>>,
    /// 宿主路径口（配置 / AOT 缓存）
    pub paths: Arc<dyn HostPaths>,
}

/// 宿主上下文（注入到 WasmPluginState）
///
/// 持有宿主子系统引用，Host Functions 通过此上下文访问宿主能力
/// plugin_services 使用两阶段初始化：new() 时为 None，PluginHost 构造完成后通过 set_services() 注入
pub struct WasmHostContext {
    /// 插件私有库窄工厂（起五原语只经它取句柄：布局 / 打开 / 加固 / 缓存）
    plugin_db_factory_slot: Arc<std::sync::RwLock<Arc<dyn PluginDbFactory>>>,
    /// 设置项读写口（起核心不持主库连接）
    settings: Arc<dyn SettingsStore>,
    /// 属主密钥存储（`host-auth-center` 域函数经它读写，不摸连接）
    secrets: Arc<dyn SecretsStore>,
    /// `pub`：移动宿主 adapter（`plugin/host_domains/storage.rs`）直读字段
    /// （绑定归位后域逻辑住宿主，与 `ports` 同侧先例）。
    pub storage: Arc<PluginStorage>,
    /// 密钥托管读缓存（v15 host-auth）：read-through（get 命中直接返回，
    /// set/delete 失效对应键）；真源为主库 plugin_secrets 表（重启后一致）
    pub(crate) secrets_cache:
        Arc<std::sync::RwLock<std::collections::HashMap<(String, String), String>>>,
    /// 前端事件投递口（`None` = 无头）
    events: Option<Arc<dyn EventSink>>,
    /// 授权询问投递口（`None` = 询问层不可用）
    prompts: Option<Arc<dyn PromptSink>>,
    /// 宿主路径口（配置 / AOT 缓存）
    paths: Arc<dyn HostPaths>,
    /// 插件私有库根目录覆盖（布局 `<root>/<plugin_id>/plugin.db`）
    ///
    /// 生产由宿主装配时注入（本端 `app_data_dir/plugins`）；无头测试经
    /// [`Self::set_plugin_db_root`] 覆盖。核心不猜测目录（的 `HostPaths`
    /// 同一方向：路径事实归宿主）。
    plugin_db_root: Arc<std::sync::RwLock<Option<PathBuf>>>,
    pub(crate) permission: Arc<PermissionManager>,
    /// 文件系统访问校验器（**桌面原样 `Arc<FsAuthChecker>`**，用户新裁决
    /// 2026-10-11「wasm-core 机制全部以桌面端为准收敛一套」）：判定链 / 授权记录 /
    /// 弹窗 / 策略档位单一实现在本 crate，双端共用同一实例类型。
    /// `first_party_dirs` 桌面由宿主注入、移动传空表（无 first-party 概念）。
    pub(crate) fs_auth: Arc<FsAuthChecker>,
    /// 网络出站授权校验器（`host-http.fetch` 的出站询问与网络授权记录）
    ///
    /// 与 `fs_auth` 同一形态（持 db 句柄 + AppHandle），判定入口分别是
    /// `authorize_outbound`（弹窗面）与 `is_granted`（任务单元无询问面）。
    /// 入站方向（`register-endpoint`）不归它管——「我要暴露什么接口」是业务编排。
    pub(crate) net_auth: Arc<NetworkAuthChecker>,
    pub message_bus: Arc<crate::bus::MessageBus>,
    /// 插件宿主服务（两阶段初始化，避免 PluginHost 与 WasmHostContext 类型互引）
    plugin_services: Arc<RwLock<Option<Arc<dyn PluginServices>>>>,
    /// host-task 执行引擎（两阶段注入：PluginHost 构造后经 [`Self::set_task_engine`] 注入；
    /// host_api/task.rs 只依赖 [`TaskEngine`] 接口，不依赖 exec::task 具体实现）
    task_engine: Arc<RwLock<Option<Arc<dyn TaskEngine>>>>,
    /// worker 调度器端口（两阶段注入：`WasmRuntime` 构造完成后由装配点经
    /// [`Self::set_worker_scheduler`] 写入；`host-worker` 入口只经它受理 job，
    /// 未注入即显性报错，不静默空转）
    worker_scheduler: Arc<std::sync::RwLock<Option<Arc<dyn WorkerSchedulerPort>>>>,
    /// 运行中进程注册表（host-process，v8）：run_id → 进程句柄
    ///
    /// 宿主侧 process 域实现（桌面 `src-tauri/src/plugin/process.rs`，
    /// 移动 `host_domains/` 内）注册/移除；kill（超时/取消）经此查找句柄。
    process_registry: Arc<ProcessRegistry>,
    /// 插件互调 api 注册表：激活登记 / 停用注销，
    /// `bus_publish` 对 `wasmnest.api.*` 请求 topic 做目标校验
    api_registry: Arc<crate::security::api_registry::ApiRegistry>,
    /// 统一授权框架（core-security）：三段决策管线 + 仲裁器注册表
    ///
    /// 改 `Arc`：宿主上下文需共享同一框架（注册表语义是宿主级，逐实例复制会丢
    /// FsAuthorizer/ApiCallAuthorizer）。
    /// 访问器 [`Self::security`] 返回 `&SecurityFramework`（`Arc::as_ref`），消费点零改动。
    security: Arc<crate::security::SecurityFramework>,
    /// 能力注册表（core-plugin-manager）：能力名 → 宿主原语/系统组件
    /// 实例（二选一装配）；宿主侧域函数内经此路由
    capabilities: Arc<dyn CapabilityProvider>,
    /// 实例级能力域端口表（强类型槽）
    ///
    /// 迁出 `wasm_core` 的能力域（ws 等）在自己的 crate 里
    /// 实现 `impl … Host for WasmPluginState`，拿不到本上下文，于是经
    /// [`wasmnest_host_kit::ports::domain_ports`] + 该域的 `PortKey` 从这里取回
    /// **与本实例同一份上下文绑定**的端口（权限管理器 / 消息总线 / 异步桥都取自它）。
    ///
    /// 为什么要表而不是全局单例：一个进程可以有多份宿主上下文（无头测试每个用例一份、
    /// 多实例并行），各有各的权限与总线；全局只有一格 ⇒ 能力域会读到别的上下文的端口。
    /// 装配点：生产经 `PluginHost::new`、无头测试经 `setup_wasm_runtime`，都在持有
    /// `Arc<WasmHostContext>` 之后调 [`Self::set_domain_ports`]。
    ///
    /// 表本体是 `DomainPortSlots`：装配 / 取用两侧由 `PortKey<T>` 在编译期对齐类型，
    /// 重复装配显性 panic（不再是「后写覆盖 + 注释约定」）。
    domain_ports: Arc<wasmnest_host_kit::ports::DomainPortSlots>,
    /// 传输端点使用事实（`backgroundTransport` 租约的唯一判据）
    ///
    /// 核心只问「该插件启动链路内是否已注册 HTTP/WS 对外端点」；具体注册表
    /// （`wasmnest-server-http` / `wasmnest-server-websocket`）留能力域 / 宿主，
    /// 由宿主装配本端口。缺省 false（无头 / 无传输面宿主），不制造空壳广播。
    transport_endpoint_usage: Arc<std::sync::RwLock<Arc<dyn TransportEndpointUsage>>>,

    /// 应用作用域共享服务注册表（宿主机制）：由宿主的插件宿主装配入口在构造参数里
    /// 注入（在任何激活之前写入）；无头 / 测试不注入 → 内核的生命周期释放为 no-op
    /// （不造假账）。
    service_registry: Arc<std::sync::RwLock<Option<Arc<wasmnest_base::service::ServiceRegistry>>>>,
    /// 宿主引擎端口（移动装配面并入超集）：auth / egress / peer /
    /// mdns / 平台桥等「离宿主无法实现」的引擎调用唯一入口。桌面构造给
    /// [`crate::host_api::ports::UnimplementedPorts`] 占位（桌面引擎调用不经过端口，命中即 fail-visible）。
    ///
    /// `pub`：移动宿主（外部 crate）的域 adapter（`plugin/{auth,connection,fs_mobile}.rs`
    /// 等）直接读字段。
    pub ports: Arc<dyn HostEnginePorts>,
    /// 平台选择器（`host-platform.pick-files` / `pick-folders` 的端实现）
    ///
    /// 机制在 `host_api/platform.rs`（`fs:pick` 权限门 + `authorize_picked` 授权
    /// 校验 + JSON 形状），选择器本体是端差异（桌面原生对话框 / 移动 SAF），
    /// 经 [`PlatformPickerPort`] 注入：
    ///
    /// - 桌面：`PluginHost::new` 末参注入宿主实现
    ///   （`桌面宿主 src-tauri/src/plugin/platform_picker.rs`）；
    /// - 移动：[`Self::new_with_ports`] 自动用 [`crate::host_api::ports::EnginePortsPlatformPicker`] 适配
    ///   已注入的 `ports`（SAF 端口）——与引擎端口同装配面，无需第二个构造参数；
    /// - 缺省 [`crate::host_api::ports::UnimplementedPlatformPicker`] fail-visible（无头 / 测试）。
    ///
    /// 槽位形态与 `host_facts` 同款（构造后才注入，读时 clone 一个 Arc）：桌面
    /// 注入发生在 `PluginHost::new` 内部、实例化之前。
    platform_picker: Arc<std::sync::RwLock<Arc<dyn PlatformPickerPort>>>,
    /// 插件安装包读取/展开端口（两阶段注入）
    ///
    /// 核心安装入口只消费 manifest 文本、展开结果与显性错误；zip 格式驱动由
    /// 双端宿主共享的具体适配 crate 实现，装配期经 [`Self::set_archive_reader`]
    /// 注入。缺省 [`wasmnest_host_api_core::plugin_archive::UnimplementedPluginArchiveReader`] fail-visible——漏装配时
    /// 安装 / 预读入口直接报错，绝不静默当作空包。
    archive_reader: Arc<std::sync::RwLock<Arc<dyn PluginArchiveReader>>>,
    /// 宿主端事实（平台标识 / 入站服务器端口；见 [`HostFactsPort`]）
    ///
    /// 单形态收口（2026-10-13）后内核不再按 `desktop-assembly` 编译期二选一端值；
    /// 端差异实现住各端宿主，装配期经 [`Self::set_host_facts`] 注入。缺省
    /// [`crate::host_api::ports::UnimplementedHostFacts`] 是 fail-visible 占位（无头 / 测试上下文命中即显性
    /// 失败，不猜端值）。
    host_facts: Arc<std::sync::RwLock<Arc<dyn HostFactsPort>>>,
    /// 运行时指标快照源（`host-metrics.snapshot` 的宿主侧句柄）
    ///
    /// 两阶段注入（同 `host_facts` / `platform_picker`）：`WasmRuntime` 构造完成后
    /// 由装配点写入 `runtime.monitor()`；缺省 `UnimplementedMetricsSnapshot`
    /// fail-visible（无头 / 测试上下文不返回空快照冒充「没有插件」）。
    metrics_snapshot: Arc<std::sync::RwLock<Arc<dyn crate::monitor::MetricsSnapshotSource>>>,
    /// 插件错误状态上报回调（移动装配面并入超集）：由
    /// `host_mark_plugin_error` 触发（置 Error + 持久化未启用 + 前端通知）。
    /// 桌面等价物是 `plugin_services.mark_plugin_error`，构造给 noop 缺省。
    pub status_reporter: Arc<dyn Fn(&str, &str) + Send + Sync>,
}

// ==================== 运行中的进程（记录 pid 供进程组 kill） ====================

/// Child 句柄由执行任务（宿主侧 process 域实现，桌面 `src-tauri/src/plugin/process.rs`，
/// 移动 `host_domains/` 内）独占持有：`Child::wait`
/// 在整个进程生命周期内独占 `&mut self`，注册表若同时持句柄，kill 路径
/// 将阻塞到进程自然退出（死锁）；按 pid 杀进程组则与 wait 无冲突。
struct RunningProcess {
    /// 发起执行的插件 ID（完成事件分发目标）
    plugin_id: String,
    /// 子进程 pid（process_group(0)/CREATE_NEW_PROCESS_GROUP 后为进程组组长）
    pid: u32,
}

/// 进程注册表（run_id → 运行中进程）
///
/// 生命周期：`process_run` 注册 → 进程结束/kill 后移除。
/// 应用退出时进程由 OS 回收（孤儿进程随宿主进程终止）。
pub struct ProcessRegistry {
    runs: std::sync::RwLock<HashMap<String, RunningProcess>>,
}

impl ProcessRegistry {
    pub fn new() -> Self {
        Self {
            runs: std::sync::RwLock::new(HashMap::new()),
        }
    }

    /// 注册运行中进程（run_id 由调用方预生成，UUID）
    ///
    /// 同步锁：临界区仅 map 操作（无 await），wasm host 调用栈内直接可用
    pub fn register(&self, run_id: String, plugin_id: String, pid: u32) {
        let mut runs = self.runs.write().unwrap_or_else(|e| e.into_inner());
        runs.insert(run_id, RunningProcess { plugin_id, pid });
    }

    /// 移除并返回进程的发起插件 ID（进程结束/kill 后调用）
    pub fn remove(&self, run_id: &str) -> Option<String> {
        let mut runs = self.runs.write().unwrap_or_else(|e| e.into_inner());
        runs.remove(run_id).map(|p| p.plugin_id)
    }

    /// 终止进程组（尽力而为）：找到记录则按 pid 杀进程组，返回是否找到
    pub async fn kill(&self, run_id: &str) -> bool {
        let pid = {
            let runs = self.runs.read().unwrap_or_else(|e| e.into_inner());
            match runs.get(run_id) {
                Some(proc) => proc.pid,
                None => return false,
            }
        };
        kill_process_group(pid).await;
        true
    }

    /// 运行中进程数（并发限制/诊断用）
    pub fn running_count(&self) -> usize {
        let runs = self.runs.read().unwrap_or_else(|e| e.into_inner());
        runs.len()
    }

    /// 终止某插件的全部派生进程组并从注册表移除
    ///
    /// 插件停用 / 卸载是唯一销毁点：guest 自己来不及或无法 `process_kill` 时，
    /// 宿主必须在回收权限前兜底，否则进程会继续运行到超时（默认 600s）。
    /// 返回杀死的进程数（0 = 无在跑进程）。
    pub async fn kill_all_for(&self, plugin_id: &str) -> usize {
        let pids: Vec<u32> = {
            let mut runs = self.runs.write().unwrap_or_else(|e| e.into_inner());
            let run_ids: Vec<String> = runs
                .iter()
                .filter(|(_, proc)| proc.plugin_id == plugin_id)
                .map(|(run_id, _)| run_id.clone())
                .collect();
            run_ids
                .into_iter()
                .filter_map(|run_id| runs.remove(&run_id).map(|proc| proc.pid))
                .collect()
        };
        for pid in &pids {
            kill_process_group(*pid).await;
        }
        pids.len()
    }
}

/// 终止进程组（尽力而为，超时 kill 与插件取消共用）
///
/// - unix：`kill -9 -<pgid>`（`process_group(0)` 保证 pgid == pid）
/// - Windows：`taskkill /F /T /PID`（/T 连带子进程树）
///
/// 返回是否成功发起（进程已退出 / pid 无效返回 false，属预期内竞态）。
///
/// **pub**：host-process 域函数随域迁宿主
/// （`src-tauri/src/plugin/process.rs`）后经本公开面复用同一条终止路径——
/// 两份实现会让「杀整组」的语义漂移（与 `check_permission` 提公开同款理由）。
pub async fn kill_process_group(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = tokio::process::Command::new("taskkill");
        cmd.args(["/F", "/T", "/PID", &pid.to_string()]);
        // CREATE_NO_WINDOW：taskkill 为控制台程序，避免超时杀进程时黑窗闪烁
        cmd.creation_flags(0x0800_0000);
        match cmd.output().await {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                tracing::warn!(
                    pid,
                    output = %String::from_utf8_lossy(&o.stderr),
                    "kill_process_group: taskkill reported failure"
                );
                false
            }
            Err(e) => {
                tracing::warn!(pid, error = %e, "kill_process_group: taskkill failed");
                false
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        // 直接系统调用杀进程组（负 pgid = 组；process_group(0) 后组 id == 进程 pid）。
        // 不使用外部 kill 命令：命令进程是第二个 tokio child，在
        // current_thread（sh 的 wait）与 ambient multi_thread（kill 命令）双 runtime
        // 共享全局 SIGCHLD handler 的场景下，kill 命令退出与目标被杀同时发生时，
        // 两个 reaper 竞争 waitpid(-1) 回收 zombie，可能吞掉 sh 的退出通知导致
        // wait() 永久挂起（CI flaky：process_kill_terminates_process_group）。
        // 同步系统调用不产生 child，从根上消除该竞争。
        let rc = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        tracing::warn!(
            pid,
            error = %err,
            "kill_process_group: kill(-pid) failed"
        );
        false
    }
}

impl WasmHostContext {
    /// 读取传输端点使用面（核心生命周期唯一取用点）
    pub fn transport_endpoint_usage(&self) -> Arc<dyn TransportEndpointUsage> {
        self.transport_endpoint_usage
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 为插件授予权限（宿主激活路径入口；与桌面 `PluginHost::activate_plugin`
    /// 的 `PermissionManager::grant_permissions` 同一实现）
    ///
    /// pub（wasm-core 纯净性收口后）：lib 集成测试（session_e2e）经此装配
    /// 权限——薄转发 `PermissionManager`（真源在 wasm-core `permission` 模块），
    /// 机制本体不变，`permission` 字段保持 pub(crate)。
    ///
    /// **双端唯一真源（2026-10-14）**：桌面与移动的权限面都只落本管理器；
    /// 移动宿主不再自持 `granted_permissions` 镜像/副本（已删）。
    pub fn grant_permissions(
        &self,
        plugin_id: &str,
        requested: &[String],
    ) -> std::collections::HashSet<String> {
        self.permission.grant_permissions(plugin_id, requested)
    }

    /// 插件是否持有指定权限（宿主侧重判定统一入口）
    ///
    /// 双端同源：桌面 `host_api::check_permission`、移动宿主 adapter
    /// （`plugin/bindings.rs` 与各 `host_domains` 端口）均经此判定。
    pub fn has_permission(&self, plugin_id: &str, permission: &str) -> bool {
        self.permission.check(plugin_id, permission)
    }

    /// 插件当前生效权限集快照（端口构造用；与 [`Self::has_permission`] 同源）
    pub fn granted_permissions(&self, plugin_id: &str) -> std::collections::HashSet<String> {
        self.permission.get_granted(plugin_id)
    }

    /// 撤销插件全部权限（停用路径；与桌面 `PluginHost::deactivate_plugin` 的
    /// `revoke_all` 同一实现）
    pub fn revoke_permissions(&self, plugin_id: &str) {
        self.permission.revoke_all(plugin_id)
    }

    /// 读取插件私有库根目录（装配输入；None = 宿主未给）
    pub(crate) fn plugin_db_root_opt(&self) -> Option<PathBuf> {
        self.plugin_db_root
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    /// 文件系统访问校验器（三层判定链单一实现，双端共用同一实例类型，见字段文档）
    pub fn fs_auth(&self) -> &Arc<FsAuthChecker> {
        &self.fs_auth
    }

    /// 同 [`Self::fs_auth`]，供机制消费面（fs 单元预检 / WASI 预打开过滤 / 宿主
    /// `plugin/{fs,platform}.rs`）按名取具体闸门
    ///
    /// 单一实例类型收敛后不再有「下转型可能失败」的情形，故返回具体值而非
    /// `Option`——恒真的 `Option` 会把断链风险藏进 `.expect()` 的 panic 里。
    pub fn fs_auth_checker(&self) -> Arc<FsAuthChecker> {
        self.fs_auth.clone()
    }

    /// 网络出站授权校验器（host-http 出站面 / 应答命令的 Tauri State）
    pub fn net_auth(&self) -> &Arc<NetworkAuthChecker> {
        &self.net_auth
    }

    /// 权限管理器（core-task 单元预检读声明闸门用，见 `exec::task`）
    pub(crate) fn permission(&self) -> &Arc<crate::permission::PermissionManager> {
        &self.permission
    }

    /// 宿主引擎端口（`host-config` 端专属项的取数通道）
    ///
    /// 机制面常编译化后，`config_get` 这类**双端全等 interface** 的实现体不能再引
    /// 某端 SDK 类型，只能经端口取本端事实（网络端口 / 下载目录等）；端口未注入的
    /// 键在域内 fail-visible 报错。
    ///
    pub fn ports(&self) -> &Arc<dyn crate::host_api::ports::HostEnginePorts> {
        &self.ports
    }

    /// 取平台选择器端口（core 交集 `host-platform.pick-*` 的端实现）
    ///
    /// 消费方是 `runtime::core_binding` 的 host-platform 绑定。
    /// 返回 clone 的 `Arc`（槽位见字段注释：桌面经 `set_platform_picker` 两阶段注入，
    /// 与 [`Self::host_facts`] 同款）。
    pub fn platform_picker(&self) -> Arc<dyn PlatformPickerPort> {
        self.platform_picker
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 取插件安装包读取/展开端口（安装入口唯一取用点）
    ///
    /// 缺省 [`wasmnest_host_api_core::plugin_archive::UnimplementedPluginArchiveReader`]：未装配时安装 / 预读入口显性
    /// 失败，不静默当作空包。返回 clone 的 `Arc`（槽位见字段注释）。
    pub fn archive_reader(&self) -> Arc<dyn PluginArchiveReader> {
        self.archive_reader
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 取宿主端事实（缺省 [`crate::host_api::ports::UnimplementedHostFacts`]；热路径只 clone 一个 Arc）
    pub fn host_facts(&self) -> Arc<dyn HostFactsPort> {
        self.host_facts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 取指标快照源（缺省是未注入即 fail-visible 的占位，命中即报错）
    pub fn metrics_snapshot(&self) -> Arc<dyn crate::monitor::MetricsSnapshotSource> {
        self.metrics_snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn process_registry(&self) -> &Arc<ProcessRegistry> {
        &self.process_registry
    }

    /// 获取宿主服务引用
    ///
    /// 在两阶段初始化完成前返回 None
    pub async fn services(&self) -> Option<Arc<dyn PluginServices>> {
        self.plugin_services.read().await.clone()
    }

    /// 获取 host-task 执行引擎引用（注入完成前返回 None）
    pub async fn task_engine(&self) -> Option<Arc<dyn TaskEngine>> {
        self.task_engine.read().await.clone()
    }

    /// worker 调度器端口引用（注入完成前返回 None）
    pub(crate) fn worker_scheduler(&self) -> Option<Arc<dyn WorkerSchedulerPort>> {
        self.worker_scheduler
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// 获取消息总线引用
    pub fn message_bus(&self) -> &Arc<crate::bus::MessageBus> {
        &self.message_bus
    }

    /// 取应用作用域共享服务注册表（注入完成前返回 None）
    pub fn service_registry(&self) -> Option<Arc<wasmnest_base::service::ServiceRegistry>> {
        self.service_registry
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 获取插件互调 api 注册表引用（互调门禁）
    pub fn api_registry(&self) -> &Arc<crate::security::api_registry::ApiRegistry> {
        &self.api_registry
    }

    /// 获取统一授权框架引用（core-security 三段决策管线）
    /// 统一授权框架（core-security）：三段决策管线 + 仲裁器注册表
    ///
    /// 改 `Arc<SecurityFramework>`（宿主上下文共享同一注册表；
    /// 历史逐实例派生 `for_plugin` 已于 2026-10-14 删），
    /// 访问器返回值不变（`Arc::as_ref` 解引用）。
    pub fn security(&self) -> &crate::security::SecurityFramework {
        self.security.as_ref()
    }

    /// 宿主侧互调调用（命令面桥接）：以宿主虚拟身份发布 JSON-RPC 请求到
    /// `wasmnest.api.<api>` topic 并等待回复。
    ///
    /// 与插件 mutual 调用的区别：调用方身份为
    /// [`crate::host_api::api::HOST_API_CALLER_ID`]
    /// （宿主不是插件，reply topic 路由 `wasmnest.api.reply.<caller>.<id>` 用）；
    /// 互调门禁（层 1）只校验目标 api 已声明、不校验调用方——未激活
    /// 插件在注册表无登记 → 门禁拒绝 → 调用方降级宿主实现。
    ///
    /// **桌面装配面门控（`desktop-assembly`）**：`host_api::api`
    /// （回复道编排）是桌面 WIT 绑定域，迁宿主前保持桌面装配面门控——
    /// 单形态（2026-10-13）起统一上下文常编译，但本方法随 `desktop-assembly`
    /// （桌面专属装配面，移动不开——移动互调经宿主侧
    /// `移动宿主 src-tauri/src/plugin/host_domains/` 域实现，不经本入口）。
    #[cfg(feature = "desktop-assembly")]
    pub fn call_plugin_api_host(
        &self,
        request_topic: &str,
        payload_json: &str,
        timeout_ms: u64,
    ) -> Result<String, String> {
        crate::host_api::api::api_call(
            self,
            self,
            self,
            crate::host_api::api::HOST_API_CALLER_ID,
            request_topic,
            payload_json,
            timeout_ms,
        )
    }

    /// 获取能力注册表引用（core-plugin-manager：系统组件装配与能力路由）
    pub fn capabilities(&self) -> &Arc<dyn CapabilityProvider> {
        &self.capabilities
    }

    /// 设置项读写口（`host-config` 的认证域 TTL 读；`host-auth` 的 TTL 写）
    pub fn settings(&self) -> &Arc<dyn SettingsStore> {
        &self.settings
    }

    /// 属主密钥存储（`host-auth-center` 域函数）
    pub fn secrets_store(&self) -> &Arc<dyn SecretsStore> {
        &self.secrets
    }

    /// 前端事件投递口（`None` = 无头；调用点按既有缺席语义处理）
    pub fn events(&self) -> Option<&Arc<dyn EventSink>> {
        self.events.as_ref()
    }

    /// 授权询问投递口（`None` = 询问层不可用）
    pub fn prompts(&self) -> Option<&Arc<dyn PromptSink>> {
        self.prompts.as_ref()
    }

    /// 宿主路径口（配置 / AOT 缓存）
    pub fn paths(&self) -> &Arc<dyn HostPaths> {
        &self.paths
    }

    /// 丢弃插件独立数据库连接（卸载时调用，dev 合入的卸载完整性）
    ///
    /// 仅从连接池移除（不删库文件）：删除插件目录前须先释放文件句柄，
    /// 否则在部分平台（Windows）会因文件仍被占用而删不掉
    pub async fn drop_plugin_db(&self, plugin_id: &str) {
        self.plugin_db_factory_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .drop_handle(plugin_id);
        tracing::debug!(plugin_id = %plugin_id, "Plugin database connection dropped");
    }

    /// 解析私有库根目录（宿主装配时注入；无头上下文同样须显式给）
    ///
    /// 根目录是**装配输入**，不再从 `app_handle` 派生——路径事实归宿主
    /// （的 `HostPaths` 同一方向）。缺席即 fail-visible，不猜临时目录。
    fn plugin_db_root_dir(&self) -> crate::Result<PathBuf> {
        self.plugin_db_root_opt().ok_or_else(|| {
            crate::AppError::Plugin(
                "plugin database unavailable: plugin_db_root was not wired by the host".to_string(),
            )
        })
    }

    /// 取插件私有库窄句柄（五原语唯一入口）：布局 / 打开 / 加固 / 缓存在工厂内
    pub(crate) async fn get_or_create_plugin_db_handle(
        &self,
        plugin_id: &str,
    ) -> crate::Result<Arc<dyn PluginDbHandle>> {
        let root = self.plugin_db_root_dir()?;
        self.plugin_db_factory_slot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .open(plugin_id, &root)
            .map_err(crate::AppError::Plugin)
    }
}
