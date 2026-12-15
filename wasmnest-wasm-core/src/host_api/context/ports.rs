//! 宿主上下文端口面：端口 trait 集 + `WasmHostContext` 对它们的实现
//!
//! 三类 trait 同住本文件：
//!
//! - **两阶段注入端口**（[`PluginServices`] / [`CapabilityProvider`] / [`TaskEngine`] /
//!   [`WorkerSchedulerPort`]）：具体实现住 manager / exec 侧，宿主上下文只持
//!   `Arc<dyn …>`——本层因此不反向依赖任何 manager / exec 具体类型。
//! - **能力转发目标**（[`CapabilityTarget`]）：系统组件实例句柄的窄端口，转发方
//!   不知道调用模型。
//! - **角色接口**（[`PermissionScope`] … [`SecretsScope`]）：域函数签名只收自己消费的
//!   窄视图，`WasmHostContext` 实现全部角色接口。
//!
//! 另有 `WasmHostContext` 对 `wasmnest_host_kit::ports::HostPorts` 的实现（能力域
//! crate 经 `Arc<dyn HostPorts>` 拿到的就是本类型）、[`HostCtxOf`]（留在宿主的
//! `impl … Host for WasmPluginState` 的向下转型出口）与 [`NoopCapabilityProvider`]
//! （能力路由缺席时的 fail-visible 占位）。

use std::pin::Pin;
use std::sync::Arc;

use wasmnest_host_api_core::secrets::SecretsStore;
use wasmnest_host_kit::state::WasmPluginState;

use super::WasmHostContext;
use crate::security::fs_auth::FsAuthChecker;

/// 插件宿主服务抽象 — 解耦 WasmHostContext 与 PluginHost 的循环依赖
///
/// WasmHostContext 需要回调插件宿主（注册会话生命周期监听器），
/// 而 PluginHost 持有 WasmHostContext —— 通过 trait 对象 + 两阶段注入打破类型互引：
/// 本模块只依赖此 trait，`PluginHost` 在 `wasm_core::manager::host` 模块中实现它
pub trait PluginServices: Send + Sync + 'static {
    // 已删除的两条注册面（`register_session_lifecycle_listener` /
    // `register_session_input_listener`）：宿主侧观察注册表与派发点一并退役，
    // 见 `session/session_manager.rs` 的「观察面（已退役）」节。

    /// 标记插件为错误状态
    ///
    /// 仅通知前端弹窗提示，不改变插件状态（保持激活，会话照常运行）。
    /// 由 `host_mark_plugin_error` Host Function 转发，插件自身检测到
    /// 配置失败（如 hooks 脚本拷贝失败）时调用。
    fn mark_plugin_error(&self, plugin_id: String, error: String);

    /// 为指定插件注册宿主周期定时器（v6）
    ///
    /// 宿主按 interval_secs 到点调用插件的 command（附当前时间参数），
    /// 幂等判断归插件。重复注册替换该插件已有定时器。
    fn register_plugin_timer(&self, plugin_id: String, interval_secs: u64, command: String);

    /// 分发进程执行完成事件到插件（host-process，v8）
    ///
    /// 由宿主侧 process 域实现（桌面 `src-tauri/src/plugin/process.rs`，
    /// 移动 `host_domains/` 内）在进程结束时调用：经插件 export
    /// `on_process_done` 投递 `{ run_id, exit_code, timed_out }`。
    /// 插件未激活/已卸载时调用失败，仅记日志（尽力而为）。
    fn dispatch_process_done(&self, plugin_id: String, event: serde_json::Value);

    /// 分发宿主并发任务事件到插件（host-task，v20）
    ///
    /// 由 core-task 消费派发任务调用（每插件单线程串行，实例锁天然要求）：
    /// 经可选导出 `events-task#on-task-event` 投递 `{ jobId, phase, ... }`；
    /// 未导出（旧 SDK 产物）时降级 `Ok(false)` → 事件丢弃 + 计数（宿主不缓存，
    /// `status` / `list-jobs` 自愈）。插件未激活/已卸载时调用失败仅记日志
    /// （尽力而为，同 dispatch_process_done）。
    fn dispatch_task_event(&self, plugin_id: String, event: serde_json::Value);

    /// 分发 worker job 终态事件到插件（host-worker）
    ///
    /// 由 worker 调度器的投递线程调用：经可选导出 `events-worker#on-worker-event`
    /// 投递 `{ jobId, state, output? | error? }`。**调用阻塞到主插件消费**（主插件
    /// 侧队列满则等待）——终态事件直载输出、没有可回查的快照，实现方不得改成
    /// 队列满即丢弃。插件未导出该接口时事件丢弃 + warn；插件已停用 / 已卸载时
    /// 调用失败仅记日志（同 `dispatch_task_event`）。
    ///
    /// 缺省实现只记 error 日志：宿主没接线时事件不会被静默吞掉。
    fn dispatch_worker_event(&self, plugin_id: String, event: serde_json::Value) {
        let job_id = event.get("jobId").and_then(|v| v.as_str()).unwrap_or("");
        let state = event.get("state").and_then(|v| v.as_str()).unwrap_or("");
        tracing::error!(
            plugin_id = %plugin_id,
            job_id = %job_id,
            state = %state,
            "[host-worker] terminal event dropped: host did not wire dispatch_worker_event"
        );
    }

    /// 安装插件随包 CLI（host-app，v8）：复制到用户 bin 目录 + 注册 PATH（幂等）
    ///
    /// 源 = 插件包目录 `cli/<file-name>`（Windows 自动补 .exe）；
    /// `bin_dir` 为空用平台默认。返回安装后的 bin 目录绝对路径。
    /// 由宿主侧 app 域实现（桌面 `src-tauri/src/plugin/app.rs`，移动
    /// `host_domains/` 内）经 block_on_async 驱动（宿主侧注册表/PATH 实现）。
    /// 返回 Box<dyn Future> 保持 trait dyn 兼容（async fn 会破坏 Arc<dyn>）。
    fn install_cli(
        &self,
        plugin_id: String,
        file_name: String,
        bin_dir: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + '_>>;

    /// 卸载插件随包 CLI（host-app，v8）：删文件 + 移除仅本插件的 PATH 条目（幂等）
    ///
    /// 应用关闭流程（deactivate_all 置位 shutting_down）中调用时自动跳过，
    /// CLI 随下次激活重新安装。
    fn uninstall_cli(
        &self,
        plugin_id: String,
        file_name: String,
        bin_dir: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>>;

    /// 插件自身资源目录（host-app，v25 函数级追加，**无权限门**）：返回插件安装
    /// 目录绝对路径（`extension_path` 剥离 verbatim 前缀，与生命周期事件 payload
    /// 的 `resource_dir` 同值）。由宿主侧 app 域实现（桌面
    /// `src-tauri/src/plugin/app.rs`，移动 `host_domains/` 内）经 block_on_async
    /// 驱动。插件未加载 → `Err`（不静默返回空串，调用方据此显性失败）。
    fn plugin_resource_dir(
        &self,
        plugin_id: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + '_>>;

    /// 把目录登记进**用户级 PATH**（host-app `register-path`）：Windows 追加
    /// `HKCU\Environment\Path` 条目（保留 `REG_EXPAND_SZ` + 广播
    /// `WM_SETTINGCHANGE`），unix 为目录下可执行文件建 `~/.local/bin` 链接。
    ///
    /// 幂等；目录须在 allowlist 根之内（应用数据根 / `~/.local`），否则拒绝并
    /// 点名实际路径——PATH 是持久化用户环境面，不能由插件任意指定。
    fn register_path(
        &self,
        plugin_id: String,
        dir: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>>;

    /// 从用户级 PATH 精确摘除该目录（host-app `unregister-path`，幂等）
    ///
    /// 只摘本目录的条目/链接，用户原有项与其他目录不动。
    fn unregister_path(
        &self,
        plugin_id: String,
        dir: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>>;
}

/// 能力查询/路由端口
///
/// host_api 侧只经本 trait 消费能力路由（`manager::capability::forward_*` 与宿主
/// 上下文访问器），不接触注册表具体类型；具体注册表在 manager 侧实现本 trait。
/// 系统组件装配（register_system_component 等）仍以具体注册表在 manager
/// 侧直连（方向合法）。
///
/// **转发目标经窄端口 [`CapabilityTarget`]**：trait 签名不再引用任何
/// manager 类型——host_api 对 manager 的类型依赖至此清零（装配域下沉后
/// `LoadedWasmPlugin` 引用一并消除）。
pub trait CapabilityProvider: Send + Sync {
    /// 能力是否已有提供者（依赖检查用；未知能力名 = 无提供者）
    fn is_available(&self, name: &str) -> bool;
    /// 返回依赖清单中未装配的能力名（依赖缺失报错用）
    fn missing(&self, dependencies: &[String]) -> Vec<String>;
    /// 注册系统组件为能力提供者（替换宿主原语，二选一装配）
    fn register_system_component(
        &self,
        name: &str,
        plugin_id: &str,
        target: Arc<dyn CapabilityTarget>,
    ) -> crate::Result<()>;
    /// 能力回落宿主原语（仅当前提供者确为该插件时生效）
    fn revert_to_host(&self, name: &str, plugin_id: &str);
    /// 撤销某系统组件的全部能力提供（停用/重建前清理）
    fn revert_all_from(&self, plugin_id: &str);
    /// 查询路由目标：系统组件提供且调用方非提供者自身时返回（提供者 ID, 转发目标）
    fn system_component_instance(
        &self,
        name: &str,
        caller_plugin_id: &str,
    ) -> Option<(String, Arc<dyn CapabilityTarget>)>;
    /// 当前提供者类别（诊断/测试用）
    fn provider_kind(&self, name: &str) -> String;
}

/// 能力转发目标（系统组件实例句柄的**窄端口**）
///
/// 转发方（manager::capability）只经本 trait 触达提供者实例，**不知道调用模型**
/// ——`mutex`（实例锁）与 `event-loop`（属主队列）在实现内部分派。
/// 实现由 `manager::host::WasmInstanceEntry` 提供（超时兜底也在实现内）。
///
/// **闭表**：方法按能力分组，组名 = `manager::capability::routable_capabilities()`
/// 里的「路由方法前缀」（内建行内核自持；能力域行的词汇由该域自报）。
/// 新增可路由能力时在此加一组方法（与那张表同步），
/// 漏加/多加由 `capability::tests::routable_capabilities_and_forward_methods_stay_in_sync`
/// 点名（该锁在两个方向都断言：表里有而此处没有 ⇒ 红；此处有而表里没有 ⇒ 红）。
///
/// 层次：外层 `Result` = **传输层**失败（trap / 超时 / 属主已停），
/// 内层 `Result` = guest 层 WIT `result<.., string>` 本体。
pub trait CapabilityTarget: Send + Sync + 'static {
    /// `host-storage.get`：`result<option<string>, string>`
    fn storage_get(
        &self,
        key: &str,
    ) -> std::result::Result<std::result::Result<Option<String>, String>, String>;
    /// `host-storage.set`（层次同 [`CapabilityTarget::storage_get`]）
    fn storage_set(
        &self,
        key: &str,
        value: &str,
    ) -> std::result::Result<std::result::Result<(), String>, String>;
    /// `host-storage.delete`（层次同 [`CapabilityTarget::storage_get`]）
    fn storage_delete(
        &self,
        key: &str,
    ) -> std::result::Result<std::result::Result<(), String>, String>;
    /// `host-mdns.browse`：`result<string, string>`（返回浏览句柄）
    fn mdns_browse(
        &self,
        service_type: &str,
    ) -> std::result::Result<std::result::Result<String, String>, String>;
    /// `host-mdns.stop-browse`：`result<bool, string>`（是否存在该句柄）
    fn mdns_stop_browse(
        &self,
        browser_id: &str,
    ) -> std::result::Result<std::result::Result<bool, String>, String>;
    /// `host-mdns.advertise`：`result<string, string>`（返回广播句柄）
    fn mdns_advertise(
        &self,
        config_json: &str,
    ) -> std::result::Result<std::result::Result<String, String>, String>;
    /// `host-mdns.stop-advertise`：`result<bool, string>`
    fn mdns_stop_advertise(
        &self,
        advertise_id: &str,
    ) -> std::result::Result<std::result::Result<bool, String>, String>;
    /// `host-mdns.is-advertising`：`result<bool, string>`
    fn mdns_is_advertising(
        &self,
        advertise_id: &str,
    ) -> std::result::Result<std::result::Result<bool, String>, String>;
}

/// host-task 执行引擎接口（消费方定义，两阶段注入，PluginServices 先例）
///
/// core-task（`exec::task`）实现本 trait；`WasmHostContext` 在 PluginHost
/// 构造完成后经 [`WasmHostContext::set_task_engine`] 注入。`host_api/task.rs`
/// 只依赖本接口做「权限门 + 解析/配额」，不再 import `exec::task`（依赖必须单向：本层不得反向依赖任务执行面）。
pub trait TaskEngine: Send + Sync + 'static {
    /// 同步批（`execute-batch`）：扇出 → join → 一次性返回全部单元结果
    ///
    /// **不再收 `host_ctx`**（wasm-core 拆 lib 时）：任务登记表需要**拥有**
    /// 一份宿主上下文强引用（任务在异步执行期间须独立于插件实例存活），而
    /// `WasmPluginState` 的宿主字段搬进机制内核后是 `Arc<dyn HostPorts>`，拿不回
    /// 具体 `Arc<WasmHostContext>`。改为**注入时捕获**——`set_task_engine` 本就是在
    /// 那一个 `Arc` 上调用的，捕获到的与调用方持有的是同一个对象，语义不变。
    fn execute_batch(&self, owner: &str, plan_json: &str) -> Result<String, String>;

    /// 异步任务（`submit`）：登记后立即返回 `task-<hex>` 句柄；终态经回调
    fn submit(&self, owner: &str, plan_json: &str) -> Result<String, String>;

    /// 任务状态自愈快照（事件丢失后查询）；`Ok(None)` = 不存在 / 非属主
    fn status(&self, owner: &str, job_id: &str) -> Result<Option<String>, String>;

    /// 协作式取消（正在执行的单元跑完或超时，未开始单元 skipped）；幂等
    fn cancel(&self, owner: &str, job_id: &str) -> Result<bool, String>;

    /// 本插件在册任务清单（自愈快照）
    fn list_jobs(&self, owner: &str) -> Result<String, String>;
}

/// worker 调度端口（消费方定义，两阶段注入，[`TaskEngine`] 先例）
///
/// `host-worker` 入口只经本 trait 受理 / 取消 job，**不认调度器具体类型**：调度器本体
/// （声明登记 / 编译缓存 / 并发位 / 终态投递线程）在执行引擎侧实现本 trait，宿主上下文
/// 只持 `Arc<dyn WorkerSchedulerPort>`。本层因此不反向依赖执行引擎，模块图保持单向。
///
/// 权限门（`worker:run`）在调用点首行，不在本端口内。
pub trait WorkerSchedulerPort: Send + Sync + 'static {
    /// 受理一次 worker 运行（`host-worker.submit`）
    ///
    /// 同步拒绝并说明原因（worker 名未声明 / 输入超限 / 在途 job 数达队列上限）；受理
    /// 成功返回 job id，运行期失败经终态事件呈现。`host` 是提交方实例持有的宿主上下文
    /// 端口（终态投递与资源仲裁都按它取）。
    fn submit(
        &self,
        plugin_id: &str,
        worker: &str,
        input: String,
        host: Arc<dyn wasmnest_host_kit::ports::HostPorts>,
    ) -> Result<String, String>;

    /// 协作式取消一个在途 job（`host-worker.cancel`）：排队中的不再启动，已在跑的靠
    /// 燃料自然终结、结果丢弃；幂等
    fn cancel(&self, plugin_id: &str, job_id: &str) -> Result<(), String>;
}

// ==================== 角色接口（接口隔离） ====================
// 域函数签名只收自己消费的窄角色视图（`&dyn XxxScope`），不再人手一个
// `&WasmHostContext` 上帝对象；`WasmHostContext` 实现全部角色接口，调用点
// `ctx.as_ref()`（&WasmHostContext）自动 unsize coerce 到任一 `&dyn` 角色。
// trait upcasting（1.86+）下域内互调满足被调者 scope 需求即可。

/// 权限仲裁视图（`check_permission` 经此取 PermissionManager）
pub trait PermissionScope: Send + Sync {
    /// 权限管理器（SDK VALID_PERMISSIONS 授权面）
    fn permission(&self) -> &Arc<crate::permission::PermissionManager>;
}

/// 插件存储视图（StorageScope，中立层）
pub trait StorageScope: Send + Sync {
    /// 插件持久化存储（SQLite plugin_storage 表）
    fn storage(&self) -> &Arc<crate::storage::PluginStorage>;
}

/// 设置项视图（核心只读设置项，不持主库）
pub trait SettingsScope: Send + Sync {
    /// 设置项只读口（`settings` 表）
    fn settings(&self) -> &Arc<dyn wasmnest_host_api_core::settings::SettingsStore>;
}

/// 文件系统访问校验视图
pub trait FsAuthScope: Send + Sync {
    /// 三层 fs 校验器（已授权路径判据，绝不从池线程触发弹窗）
    fn fs_auth(&self) -> &Arc<FsAuthChecker>;

    /// 取具体闸门实例（机制方法消费面用）
    ///
    /// 默认实现克隆 `fs_auth()`——槽已收敛为单一具体类型，无下转型可言；本方法
    /// 让**窄接口消费方**（只拿得到 `&dyn FsAuthScope` 的域函数与宿主 adapter）
    /// 也能触达机制方法，而不必把整个上下文类型拖进签名。
    fn fs_auth_checker(&self) -> Arc<FsAuthChecker> {
        self.fs_auth().clone()
    }
}

/// 网络出站授权视图（`host-http.fetch` 的出站判定面）
pub trait NetworkAuthScope: Send + Sync {
    /// 出站授权校验器（`authorize_outbound` 弹窗面 / `is_granted` 无询问面）
    fn net_auth(&self) -> &Arc<crate::security::network_auth::NetworkAuthChecker>;
}

/// 消息总线视图
pub trait BusScope: Send + Sync {
    /// 内核消息总线（发布/订阅/事件广播）
    fn message_bus(&self) -> &Arc<crate::bus::MessageBus>;
}

/// 本上下文是机制内核的宿主能力端口实现（wasm-core 拆 lib 时）
///
/// `WasmPluginState` 住在 `wasmnest-host-kit`，它的 `host` 字段是
/// `Arc<dyn HostPorts>`——kit 不能认识本类型，否则整个宿主（tauri / 数据库 /
/// 授权闸门）会被拖进机制内核。双向各走一条路：
///
/// - **kit → 宿主**：下面这个 impl（能力 crate 经 `Arc<dyn HostPorts>` 拿到的就是本类型）
/// - **宿主 → 具体类型**：[`HostCtxOf`] 扩展 trait 的向下转型
///
/// 新增能力域时**不要**在这里堆方法——迁出的能力域按 `wasmnest-base::ports`
/// 先例自声明窄端口 trait，宿主在 adapter 层实现它们。
impl wasmnest_host_kit::ports::HostPorts for WasmHostContext {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    /// 实例级能力域端口下发（擦除视图；未装配该域 ⇒ `None`，由能力域按自己的兜底口径处理）
    ///
    /// 能力域**不直接**用它：一律走 [`wasmnest_host_kit::ports::domain_ports`] +
    /// 本域的 `PortKey`（强类型）。本方法只做擦除视图，供 kit 的
    /// 类型化还原与诊断使用。
    fn domain_ports(&self, domain: &str) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        self.domain_ports.raw(domain)
    }
}

/// 从插件实例状态取回宿主上下文（core 域接口的向下转型出口）
///
/// 只给**留在宿主的** `impl … Host for WasmPluginState` 用（它们本来就住在
/// 宿主 crate 内，能直接指名 `WasmHostContext`）；迁出的能力域不碰本 trait，
/// 它们消费的是各自 crate 声明的窄端口。类型不符时 panic 并带出期望/实际类型名
/// （fail-visible：装配期编程错误，不静默降级为「拿不到宿主能力」）。
pub(crate) trait HostCtxOf {
    /// 宿主上下文引用
    fn host_ctx(&self) -> &WasmHostContext;
}

impl HostCtxOf for WasmPluginState {
    fn host_ctx(&self) -> &WasmHostContext {
        wasmnest_host_kit::ports::downcast_host(&*self.host)
    }
}

/// 插件宿主服务视图（两阶段注入的 PluginServices trait 对象）
pub trait ServicesScope: Send + Sync {
    /// 宿主服务引用（两阶段初始化完成前返回 None；async：内部 async RwLock；
    /// Pin<Box<dyn Future>> 返回保持 dyn 兼容）
    fn services<'a>(
        &'a self,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = Option<Arc<dyn crate::host_api::context::PluginServices>>,
                > + Send
                + 'a,
        >,
    >;
}

/// 进程注册表视图（host-process，v8）
pub trait ProcessScope: Send + Sync {
    /// 运行中进程注册表（run_id → 进程句柄）
    fn process_registry(&self) -> &Arc<crate::host_api::context::ProcessRegistry>;
}

/// 插件互调 api 注册表视图（互调门禁）
pub trait ApiRegistryScope: Send + Sync {
    /// 激活登记 / 停用注销的 api 注册表
    fn api_registry(&self) -> &Arc<crate::security::api_registry::ApiRegistry>;
}

/// 统一授权框架视图（core-security 三段决策管线）
pub trait SecurityScope: Send + Sync {
    /// 授权框架（authorize 决策 + 仲裁器注册表 + monitor 埋点）
    fn security(&self) -> &crate::security::SecurityFramework;
}

/// 能力路由视图（trait 化端口，host_api 只经 &dyn 消费）
pub trait CapabilityScope: Send + Sync {
    /// 能力查询/路由端口
    fn capabilities(&self) -> &Arc<dyn CapabilityProvider>;
}

/// 密钥托管读缓存视图（v15 host-auth；set/delete 失效对应键）
pub trait SecretsScope: Send + Sync {
    /// read-through 缓存（真源为主库 plugin_secrets 表）
    fn secrets_cache(
        &self,
    ) -> &Arc<std::sync::RwLock<std::collections::HashMap<(String, String), String>>>;

    /// 属主密钥存储（窄端口；宿主域函数不摸主库连接）
    fn secrets_store(&self) -> &Arc<dyn SecretsStore>;
}

// ==================== WasmHostContext 角色接口实现 ====================

impl PermissionScope for WasmHostContext {
    fn permission(&self) -> &Arc<crate::permission::PermissionManager> {
        self.permission()
    }
}

impl StorageScope for WasmHostContext {
    fn storage(&self) -> &Arc<crate::storage::PluginStorage> {
        &self.storage
    }
}

impl SettingsScope for WasmHostContext {
    fn settings(&self) -> &Arc<dyn wasmnest_host_api_core::settings::SettingsStore> {
        &self.settings
    }
}

impl FsAuthScope for WasmHostContext {
    fn fs_auth(&self) -> &Arc<FsAuthChecker> {
        &self.fs_auth
    }
}

impl NetworkAuthScope for WasmHostContext {
    fn net_auth(&self) -> &Arc<crate::security::network_auth::NetworkAuthChecker> {
        self.net_auth()
    }
}

impl BusScope for WasmHostContext {
    fn message_bus(&self) -> &Arc<crate::bus::MessageBus> {
        self.message_bus()
    }
}

impl ServicesScope for WasmHostContext {
    fn services<'a>(
        &'a self,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = Option<Arc<dyn crate::host_api::context::PluginServices>>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(self.services())
    }
}

impl ProcessScope for WasmHostContext {
    fn process_registry(&self) -> &Arc<crate::host_api::context::ProcessRegistry> {
        self.process_registry()
    }
}

impl ApiRegistryScope for WasmHostContext {
    fn api_registry(&self) -> &Arc<crate::security::api_registry::ApiRegistry> {
        self.api_registry()
    }
}

impl SecurityScope for WasmHostContext {
    fn security(&self) -> &crate::security::SecurityFramework {
        self.security()
    }
}

impl CapabilityScope for WasmHostContext {
    fn capabilities(&self) -> &Arc<dyn CapabilityProvider> {
        self.capabilities()
    }
}

impl SecretsScope for WasmHostContext {
    fn secrets_cache(
        &self,
    ) -> &Arc<std::sync::RwLock<std::collections::HashMap<(String, String), String>>> {
        &self.secrets_cache
    }

    fn secrets_store(&self) -> &Arc<dyn SecretsStore> {
        &self.secrets
    }
}

/// 能力注册表缺失占位（移动 `new_with_ports` 缺省注入）——所有路由方法
/// fail-visible 拒绝（移动形态无能力路由消费方；若新增消费点须停下评估归属）。
/// 空能力提供者（无头装配 / 测试：任何能力查询都视为「无提供者」）
///
/// 与 `UnimplementedPorts` 同向：缺席不 panic，由调用点按 fail-visible 处理。
pub struct NoopCapabilityProvider;

impl CapabilityProvider for NoopCapabilityProvider {
    fn is_available(&self, _name: &str) -> bool {
        false
    }
    fn missing(&self, dependencies: &[String]) -> Vec<String> {
        dependencies.to_vec()
    }
    fn register_system_component(
        &self,
        _name: &str,
        _plugin_id: &str,
        _target: Arc<dyn CapabilityTarget>,
    ) -> crate::Result<()> {
        Err(crate::AppError::Internal(
            "capability registry not wired in mobile headless context".to_string(),
        ))
    }
    fn revert_to_host(&self, _name: &str, _plugin_id: &str) {}
    fn revert_all_from(&self, _plugin_id: &str) {}
    fn system_component_instance(
        &self,
        _name: &str,
        _caller_plugin_id: &str,
    ) -> Option<(String, Arc<dyn CapabilityTarget>)> {
        None
    }
    fn provider_kind(&self, _name: &str) -> String {
        "noop".to_string()
    }
}
