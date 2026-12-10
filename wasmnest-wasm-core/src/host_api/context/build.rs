//! 宿主上下文装配面：三个构造器 + 两阶段注入 setter
//!
//! - [`WasmHostContext::new`]：桌面装配面（持久化件 + 权限 / fs 闸门 / 总线 / 能力端口）
//! - [`WasmHostContext::new_with_ports`] / [`WasmHostContext::new_headless`]：经引擎端口
//!   的装配面与它的无头变体（端口取 `UnimplementedPorts` 占位）
//! - `set_*`：装配点拿到 `Arc<WasmHostContext>` 之后的两阶段注入（宿主服务 / 任务引擎 /
//!   worker 调度器 / 端事实 / 平台选择器 / 安装包读取 / 指标快照源 / 私有库工厂 /
//!   私有库根目录 / 服务注册表 / 能力域端口表 / 传输端点使用面）
//!
//! 字段本体与访问器在 `context.rs`，端口 trait 在 `context/ports.rs`。

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::RwLock;

use super::ports::{
    CapabilityProvider, NoopCapabilityProvider, PluginServices, TaskEngine, WorkerSchedulerPort,
};
use super::{HostStorageParts, ProcessRegistry, WasmHostContext};
use crate::host_api::ports::{
    EnginePortsPlatformPicker, HostEnginePorts, HostFactsPort, PlatformPickerPort,
    TransportEndpointUsage, UnimplementedHostFacts, UnimplementedPlatformPicker,
    UnimplementedPorts, UnimplementedTransportEndpointUsage,
};
use crate::permission::PermissionManager;
use crate::security::fs_auth::FsAuthChecker;
use crate::security::network_auth::NetworkAuthChecker;
use wasmnest_host_api_core::plugin_archive::{
    PluginArchiveReader, UnimplementedPluginArchiveReader,
};
use wasmnest_host_api_core::plugin_db::PluginDbFactory;

impl WasmHostContext {
    /// 创建宿主上下文
    ///
    /// 事件 / 询问 / 路径能力由 `parts` 注入；缺席语义按各调用点既有规则。
    /// `capabilities`（DIP 注入）：宿主上下文持 trait 对象，不依赖
    /// manager 具体注册表；重构为 Builder 留后续。
    pub fn new(
        parts: HostStorageParts,
        permission: Arc<PermissionManager>,
        fs_auth: Arc<FsAuthChecker>,
        message_bus: Arc<crate::bus::MessageBus>,
        capabilities: Arc<dyn CapabilityProvider>,
    ) -> Self {
        let api_registry = Arc::new(crate::security::api_registry::ApiRegistry::new());
        // 网络出站授权：与 fs_auth 共用同一份授权账本 + 同一份询问口
        let net_auth = Arc::new(NetworkAuthChecker::with_ledger(
            parts.storage.auth_ledger(),
            parts.prompts.clone(),
        ));
        // 统一授权框架：注册既有资源的仲裁器（fs 三层校验 / api-call 互调门）
        let security = Arc::new(crate::security::SecurityFramework::new());
        security.register(Arc::new(crate::security::framework::FsAuthorizer::new(
            permission.clone(),
            fs_auth.clone(),
        )));
        security.register(Arc::new(
            crate::security::framework::ApiCallAuthorizer::new(api_registry.clone()),
        ));
        let events = parts.events.clone();
        let prompts = parts.prompts.clone();
        let paths = parts.paths.clone();
        Self {
            storage: parts.storage,
            settings: parts.settings,
            secrets: parts.secrets,
            events,
            prompts,
            paths,
            secrets_cache: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            permission,
            fs_auth,
            net_auth,
            message_bus,
            plugin_services: Arc::new(RwLock::new(None)),
            task_engine: Arc::new(RwLock::new(None)),
            worker_scheduler: Arc::new(std::sync::RwLock::new(None)),
            process_registry: Arc::new(ProcessRegistry::new()),
            api_registry,
            security,
            capabilities,
            // 私有库根目录：宿主装配时给本端数据目录；无头测试可构造后覆盖
            plugin_db_root: Arc::new(std::sync::RwLock::new(parts.plugin_db_root)),
            // 插件私有库工厂：宿主显式装配（无头默认 fail-visible）
            plugin_db_factory_slot: Arc::new(std::sync::RwLock::new(parts.plugin_db_factory)),
            // 能力域端口表：构造时为空，由持有 `Arc<WasmHostContext>` 的装配点注入
            domain_ports: Arc::new(wasmnest_host_kit::ports::DomainPortSlots::new()),
            // 传输端点使用面：宿主装配（桌面 HTTP installer）写入；缺省 false
            transport_endpoint_usage: Arc::new(std::sync::RwLock::new(Arc::new(
                UnimplementedTransportEndpointUsage,
            ))),

            // 应用作用域服务注册表：两阶段注入（宿主装配写入），无头不注入
            service_registry: Arc::new(std::sync::RwLock::new(None)),
            // 移动装配面三字段缺省（ports 命中即 fail-visible / granted 恒空 /
            // status_reporter noop）
            ports: Arc::new(UnimplementedPorts),
            // 选择器缺省 fail-visible（桌面在 `PluginHost::new` 注入宿主实现）
            platform_picker: Arc::new(std::sync::RwLock::new(Arc::new(
                UnimplementedPlatformPicker,
            ))),
            // 安装包读取缺省 fail-visible（宿主装配期经 `set_archive_reader` 覆盖）
            archive_reader: Arc::new(std::sync::RwLock::new(Arc::new(
                UnimplementedPluginArchiveReader,
            ))),
            // 端事实缺省：未注入即 fail-visible（`set_host_facts` 装配期覆盖）
            host_facts: Arc::new(std::sync::RwLock::new(Arc::new(UnimplementedHostFacts))),
            // 指标快照缺省：未注入即 fail-visible（装配期写 `runtime.monitor()`）
            metrics_snapshot: Arc::new(std::sync::RwLock::new(Arc::new(
                UnimplementedMetricsSnapshot,
            ))),
            status_reporter: Arc::new(|_, _| {}),
        }
    }

    /// 移动装配构造器：桌面全字段给缺省 + 注入移动需要面。
    ///
    /// 用户裁决 2026-10-11「wasm-core 机制全部以桌面为准收敛一套」：`fs_auth`
    /// 与桌面同型 `Arc<FsAuthChecker>`（移动不再自持闸门实现，白名单管理命令随
    /// 移动实现退役——路径白名单 / 插件白名单语义不进入统一机制）；`permission` /
    /// `capabilities` 给空缺省（权限判定走内核 `PermissionManager`、由激活路径授予，
    /// 能力路由无消费方；逐实例 `for_plugin` 派生已退役——调用方直接 `Arc::clone`
    /// 共享上下文）。
    /// 平台选择器**从 `ports` 派生**（[`EnginePortsPlatformPicker`]）：移动的 SAF
    /// 选择器端口与引擎端口同住 `plugin/host_ports.rs`，本构造器把两者一次接线；
    /// 端口未装配时推选即 `port_err` fail-visible（与 `new_headless` 同口径）。
    pub fn new_with_ports(
        parts: HostStorageParts,
        fs_auth: Arc<FsAuthChecker>,
        message_bus: Arc<crate::bus::MessageBus>,
        status_reporter: Arc<dyn Fn(&str, &str) + Send + Sync>,
        ports: Arc<dyn HostEnginePorts>,
    ) -> Self {
        let net_auth = Arc::new(NetworkAuthChecker::with_ledger(
            parts.storage.auth_ledger(),
            parts.prompts.clone(),
        ));
        // 选择器从引擎端口派生（移动 HostPorts 在装配期捕获本端句柄；适配器只接线）
        let platform_picker: Arc<dyn PlatformPickerPort> =
            Arc::new(EnginePortsPlatformPicker::new(ports.clone()));
        let events = parts.events.clone();
        let prompts = parts.prompts.clone();
        let paths = parts.paths.clone();
        // 统一授权框架：**必须注册仲裁器**——`Framework::authorize` 对未注册资源
        // 直接 `Deny`（fail-closed），未注册即有 fs 原语全被拒的静默断链（
        // `host_api::fs` 的每条原语都经 `authorize_fs` 走本框架）。本构造器是
        // 移动装配面（生产 `PluginManager::init_wasm_runtime` 与 `new_headless`
        // 都经它），托盘 = `WasmHostContext::new`（桌面装配面）——两处注册同一批
        // 仲裁器，漏一处就是端间行为分叉。
        let permission = Arc::new(crate::permission::PermissionManager::new());
        let api_registry = Arc::new(crate::security::api_registry::ApiRegistry::new());
        let security = Arc::new(crate::security::SecurityFramework::new());
        security.register(Arc::new(crate::security::framework::FsAuthorizer::new(
            permission.clone(),
            fs_auth.clone(),
        )));
        security.register(Arc::new(
            crate::security::framework::ApiCallAuthorizer::new(api_registry.clone()),
        ));
        Self {
            storage: parts.storage,
            settings: parts.settings,
            secrets: parts.secrets,
            events,
            prompts,
            paths,
            plugin_db_factory_slot: Arc::new(std::sync::RwLock::new(parts.plugin_db_factory)),
            secrets_cache: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            plugin_db_root: Arc::new(std::sync::RwLock::new(parts.plugin_db_root)),
            permission,
            fs_auth,
            net_auth,
            message_bus,
            plugin_services: Arc::new(RwLock::new(None)),
            task_engine: Arc::new(RwLock::new(None)),
            worker_scheduler: Arc::new(std::sync::RwLock::new(None)),
            process_registry: Arc::new(ProcessRegistry::new()),
            api_registry,
            security,
            capabilities: Arc::new(NoopCapabilityProvider),
            domain_ports: Arc::new(wasmnest_host_kit::ports::DomainPortSlots::new()),
            // 传输端点使用面：宿主装配（移动无传输面时保持缺省 false）
            transport_endpoint_usage: Arc::new(std::sync::RwLock::new(Arc::new(
                UnimplementedTransportEndpointUsage,
            ))),

            service_registry: Arc::new(std::sync::RwLock::new(None)),
            ports,
            platform_picker: Arc::new(std::sync::RwLock::new(platform_picker)),
            // 安装包读取缺省 fail-visible（宿主装配期经 `set_archive_reader` 覆盖）
            archive_reader: Arc::new(std::sync::RwLock::new(Arc::new(
                UnimplementedPluginArchiveReader,
            ))),
            // 端事实缺省：移动/桌面宿主装配后经 `set_host_facts` 注入本端实现
            host_facts: Arc::new(std::sync::RwLock::new(Arc::new(UnimplementedHostFacts))),
            // 指标快照缺省：移动装配点随后写 `runtime.monitor()`（同 `host_facts` 两阶段）
            metrics_snapshot: Arc::new(std::sync::RwLock::new(Arc::new(
                UnimplementedMetricsSnapshot,
            ))),
            status_reporter,
        }
    }

    /// 无头构造（移动测试夹具）：端口取 [`UnimplementedPorts`] 占位——
    /// 无头上下文命中引擎调用一律 fail-visible 拒绝
    pub fn new_headless(
        parts: HostStorageParts,
        fs_auth: Arc<FsAuthChecker>,
        message_bus: Arc<crate::bus::MessageBus>,
        status_reporter: Arc<dyn Fn(&str, &str) + Send + Sync>,
    ) -> Self {
        Self::new_with_ports(
            parts,
            fs_auth,
            message_bus,
            status_reporter,
            Arc::new(UnimplementedPorts),
        )
    }

    /// 为某能力域装配**实例级**端口（生产与无头测试共用此入口）
    ///
    /// 端口对象类型由 [`wasmnest_host_kit::ports::PortKey`] 钉死（每个能力域在自己
    /// crate 里声明一条 `PORTS_KEY: PortKey<dyn 该域端口>`）——装错类型**编译不过**，
    /// 不再靠 `Arc<dyn Any>` + 运行期下转型。
    ///
    /// # Panics
    ///
    /// 同一域重复装配 panic 并点名（装配期编程错误）。旧实现是「后写覆盖」，
    /// 依赖「装配点只有一个」的注释约定；多上下文 / 双装配点场景下静默错绑比
    /// 启动即炸难诊断得多。无头测试要在用例内换端口，先
    /// [`wasmnest_host_kit::ports::DomainPortSlots::clear`]。
    pub fn set_domain_ports<T>(&self, key: wasmnest_host_kit::ports::PortKey<T>, ports: Arc<T>)
    where
        T: ?Sized + Send + Sync + 'static,
    {
        self.domain_ports.install(key, ports);
    }

    /// 装配传输端点使用面（宿主在启动链路装配期写入；重复写入覆盖）
    ///
    /// 桌面宿主由 HTTP 域 installer 在 [`crate::host_api::install_capability_domain_ports`]
    /// 遍历时写入（早于任何插件激活）；移动无传输面时保持缺省 false。
    pub fn set_transport_endpoint_usage(&self, usage: Arc<dyn TransportEndpointUsage>) {
        *self
            .transport_endpoint_usage
            .write()
            .unwrap_or_else(|e| e.into_inner()) = usage;
    }

    /// 插件私有库根目录覆盖：生产为 `None`（走 `app_handle` 的
    /// `app_data_dir()/plugins/<plugin_id>`）；无头/集成测试无 AppHandle
    /// （tao 事件循环不允许测试线程建 AppHandle），激活会话中心等插件前经此
    /// 注入临时根目录以获得真实私有库——认证记录下沉（v24）后配对/历史真源
    /// 在插件私有库，无私有库的无头上下文无法驱动认证链路。
    pub fn set_plugin_db_root(&self, root: Option<PathBuf>) {
        *self
            .plugin_db_root
            .write()
            .unwrap_or_else(|e| e.into_inner()) = root;
    }

    /// 装配期注入宿主平台选择器（桌面端；移动经 `new_with_ports` 自动派生）
    ///
    /// 与 [`Self::set_host_facts`] 同款两阶段注入：`PluginHost::new` 在实例化 /
    /// 激活**之前**写入——插件激活期的选择器调用（如果有）也必须拿到宿主实现，
    /// 不能只在运行期可用。宿主实现住 `plugin/platform_picker.rs`。
    pub fn set_platform_picker(&self, picker: Arc<dyn PlatformPickerPort>) {
        *self
            .platform_picker
            .write()
            .unwrap_or_else(|e| e.into_inner()) = picker;
    }

    /// 装配插件安装包读取/展开端口（宿主启动期注入）
    ///
    /// 与 [`Self::set_platform_picker`] 同款两阶段注入：宿主在创建 `PluginHost`
    /// 后、处理任何安装命令前写入。重复写入覆盖（测试上下文可换实现）。
    pub fn set_archive_reader(&self, reader: Arc<dyn PluginArchiveReader>) {
        *self
            .archive_reader
            .write()
            .unwrap_or_else(|e| e.into_inner()) = reader;
    }

    /// 装配期注入宿主端事实（平台标识 / 入站服务器端口）
    ///
    /// **必须在任何插件 `activate()` 之前调用**（与 [`Self::set_metrics_snapshot_source`]
    /// 同款两阶段注入）：共享产物（file-transfer 单产物）在激活期经
    /// `host-platform.platform()` 探测端值，漏注入 = 激活失败（fail-visible，
    /// 不静默降级成某一端）。端实现住各端宿主（桌面
    /// `plugin/host_facts.rs` / 移动 `plugin/host_ports.rs`），内核零端名。
    pub fn set_host_facts(&self, facts: Arc<dyn HostFactsPort>) {
        *self.host_facts.write().unwrap_or_else(|e| e.into_inner()) = facts;
    }

    /// 装配期注入运行时指标快照源（`WasmRuntime::monitor()`）
    ///
    /// 与 [`Self::set_host_facts`] 同款两阶段注入：必须在任何插件能调用
    /// `host-metrics.snapshot` 之前写入。桌面 / 移动装配点各一次。
    pub fn set_metrics_snapshot_source(
        &self,
        source: Arc<dyn crate::monitor::MetricsSnapshotSource>,
    ) {
        *self
            .metrics_snapshot
            .write()
            .unwrap_or_else(|e| e.into_inner()) = source;
    }

    /// 两阶段初始化：PluginHost 构造完成后注入宿主服务
    ///
    /// 必须在 PluginHost::new() 返回后、任何插件 activate 之前调用
    pub async fn set_services(&self, services: Arc<dyn PluginServices>) {
        *self.plugin_services.write().await = Some(services);
    }

    /// 两阶段初始化：PluginHost 构造完成后注入 host-task 执行引擎（core-task）
    ///
    /// 与 [`Self::set_services`] 同构：必须在任何插件 activate 之前调用，
    /// 否则 `host-task` 入口报「engine not available」fail-visible
    pub async fn set_task_engine(&self, engine: Arc<dyn TaskEngine>) {
        *self.task_engine.write().await = Some(engine);
    }

    /// 两阶段初始化：注入 worker 调度器端口（`WasmRuntime` 构造完成后由装配点调用）
    ///
    /// 必须在任何插件激活之前完成，否则 `host-worker.submit` / `cancel` 报
    /// 「调度器未装配」fail-visible。
    ///
    /// 参数是端口 trait 对象：调度器本体在执行引擎侧实现 [`WorkerSchedulerPort`]，
    /// 传具体类型的 `Arc` 会在调用点自动 unsize coerce（装配点写法不变）。
    pub fn set_worker_scheduler(&self, scheduler: Arc<dyn WorkerSchedulerPort>) {
        *self
            .worker_scheduler
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(scheduler);
    }

    /// 注入应用作用域共享服务注册表
    ///
    /// 生产路径经 `PluginHost::new` 构造参数在**任何激活之前**写入（L1/L2 角色组件
    /// 可能在构造内激活并注册端点）；无头 / 测试不注入 → 内核在停用 / 激活失败 /
    /// Error 三条路径上的释放为 no-op。也可在宿主装配后覆盖（幂等）。
    pub fn set_service_registry(
        &self,
        registry: Option<Arc<wasmnest_base::service::ServiceRegistry>>,
    ) {
        *self
            .service_registry
            .write()
            .unwrap_or_else(|e| e.into_inner()) = registry;
    }

    /// 注入插件私有库工厂（宿主装配期；`None` 保留默认 SQLite 实现）
    ///
    /// 用于宿主自带布局 / 内存替身：五原语只认端口，不认具体SQLite。
    pub fn set_plugin_db_factory(&self, factory: Arc<dyn PluginDbFactory>) {
        // 字段是不可变 `Arc`：替换需内部可变，见 `plugin_db_factory_slot`
        *self
            .plugin_db_factory_slot
            .write()
            .unwrap_or_else(|e| e.into_inner()) = factory;
    }
}

/// 指标快照源缺失占位（无头 / 测试 / 装配漏接）
///
/// **fail-visible**：返回 `Err` 而不是 `{}`——空快照会让监控应用把「宿主没接上」
/// 显示成「没有插件在跑」，正好掩盖故障。
struct UnimplementedMetricsSnapshot;

impl crate::monitor::MetricsSnapshotSource for UnimplementedMetricsSnapshot {
    fn snapshot_json(&self) -> Result<String, String> {
        Err("metrics snapshot unavailable: host runtime not wired".to_string())
    }
}
