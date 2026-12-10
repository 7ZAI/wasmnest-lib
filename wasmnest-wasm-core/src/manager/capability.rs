//! 能力注册表与系统组件装配（core-plugin-manager）
//!
//! 能力模型：
//! - 能力名 = WIT host-* 接口名（如 `host-storage`），应用插件经 manifest
//!   `dependencies` 声明依赖；
//! - 每个能力恰有一个提供者（二选一装配）：宿主 Rust 原语（缺省，现状直连）
//!   或 WASM 系统组件实例（manifest `type: "system"` 的插件，激活时按组件
//!   实际导出的同形接口注册）；
//! - 应用插件的 import 调用经 Linker 进入宿主函数（桌面 `src-tauri/src/plugin/*`，
//!   移动 `host_domains/`），路由层查询本注册表：命中系统组件提供者则 host-side
//!   转发到该组件实例的同形导出（组件间不共享内存，载荷在 WIT 类型边界序列化），
//!   否则走宿主原语（现状路径）。
//!
//! 故障自愈：系统组件调用 trap / 传输出错时，错误隔离为调用方的
//! `Err(string)` 返回（不扩散到应用插件实例），同时该能力回落为宿主原语
//! 提供者——其停用/trap 不造成能力**永久**缺失（能力随时可被重新激活的
//! 组件再次装配）。
//!
//! 术语：本文件沿用的「系统组件」= 既定裁决的 **L1 基础服务**（`type: basic-service`，
//! 旧拼写 `system` 仍按别名解析）。**不**承诺「只停不删」：按 kind 拒绝卸载的守卫尚未
//! 实现（`uninstall_plugin` 只判「未启用」），要随第一个真实 L1 组件同批补
//! （既定的 L1 清单第 3 项）——故此处不得再写「只停不删」。
//!
//! 已知边界：能力提供链不成环（系统组件转发调用中再消费由另一系统组件
//! 提供的同能力会因实例互斥锁重入而等待；fixture 期不检测环，部署约定
//! 系统组件不消费自己提供的能力）。自调用（提供者 == 调用方）直接回落
//! 宿主原语，避免死锁。

use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::{Arc, RwLock};

use wasmtime::component::Instance;
use wasmtime::Store;

use crate::host_api::context::CapabilityTarget;
use wasmnest_host_kit::WasmPluginState;

// ==================== 能力名与导出探测表 ====================

/// host-storage 能力（WIT `wasmnest:plugin@<version>/host-storage`，装配框架首条路由能力）
///
/// 内建可路由行（见 [`routable_capabilities`] 与 [`storage_exports`]）：它的端口与真源都在内核/宿主内
/// （`host_api/sqlite_ports.rs`），故词汇由内核自持。**能力域侧的能力一律自报**
/// （`host-mdns` 见 `wasmnest-discovery-engine::routing`，迁移后）——内核不得
/// 再出现任何能力域的字面量。
pub(crate) const CAP_HOST_STORAGE: &str = "host-storage";

/// auth-policy 能力（桌面独有——认证中心能力，双端偏离同 host-auth）：
/// 认证中心导出 `verify-device-token` 策略，宿主 server 中间件验签后取策略。
/// 与其他路由能力不同，本能力**不进注册表路由**（消费方是宿主中间件而非
/// 插件 import）——中间件按插件 ID 直查认证中心实例，见
/// `PluginHost::call_auth_policy`（并入统一 guest 门面，不再直锁实例）。
pub(crate) const CAP_AUTH_POLICY: &str = "auth-policy";

/// 能力接口导出函数名（`ItemName` 路径语法 `ns:pkg/iface.func@version`——组件的接口
/// 导出是「接口实例」嵌套形态，平名字符串 `iface#func` 无法被
/// `Instance::get_func` 的 str 查找命中，wasmtime 47 实证）
///
/// **不设本地常量**：表项一律经 [`crate::contract::export_item`] 派生（版本后缀是
/// 构造参数，真源在 `wasmnest-contract` crate 的 `PACKAGE_VERSION`）。写成 `const`
/// 会把版本复制到第二处——那正是迁移时要消灭的散落字面量。

/// `host-storage` 内建行的导出表（端口住宿主 `host_api/sqlite_ports.rs`）
///
/// **为什么是函数而不是 `const`**：表项含派生版本，`const` 上下文不可用；`OnceLock`
/// 缓存保证与 `routable_capabilities()` 的 `&'static [&'static str]` 形态兼容
/// （闭表锁按 `&[&str]` 逐字比对，返回 `String` 会把整条链改成 `Vec<String>`）。
fn storage_exports() -> &'static [&'static str] {
    static TABLE: OnceLock<&'static [&'static str]> = OnceLock::new();
    TABLE.get_or_init(|| {
        Box::leak(Box::new([
            crate::contract::export_item("host-storage", "get"),
            crate::contract::export_item("host-storage", "set"),
            crate::contract::export_item("host-storage", "delete"),
        ]))
    })
}

/// `host-mdns` 五条原语的导出函数名（经 [`crate::contract::export_item`] 派生）
///
/// **这是调用面的一半，不是词汇真源**：提供者**探测**用的导出表由该域自报
/// （`wasmnest-discovery-engine::routing::EXPORTS`，迁移后）；而这组派生值是
/// **wasm 编译期具名调用面**的输入（`manager/host/owner.rs` 的 `OpKind::export`——
/// 闭集 op 的依据见该文件「闭集而非泛型的依据」，泛型 erase 会退化成动态 `Val`
/// 编解码）。两处是同一组字符串，由
/// [`tests::mdns_call_surface_names_match_the_domain_self_report`] 逐字钉住。
///
/// 认证策略导出函数名（`auth-policy` 接口实例形态）同样经
/// [`crate::contract::export_item`] 派生，见 [`probe_only_capabilities`]。

/// 路由方法前缀（可路由表第二项；内建行自持，能力域行的前缀随词汇自报）
///
/// 一个可路由能力的三层方法族统一用 `<PREFIX>` 开头，**跨三层同名**：
///
/// 1. 能力域端口（消费方声明，能力域 crate 内）：
///    `SqlitePorts::forward_storage_*` / `DiscoveryPorts::forward_mdns_*`；
/// 2. 本模块的转发函数：`forward_storage_get` / `forward_mdns_browse`；
/// 3. 提供者窄端口 [`CapabilityTarget`]（声明形状，无 `forward_` 前缀）：
///    `storage_get` / `mdns_browse`。
///
/// **为什么把前缀写进表里**：这三层是「一个能力一组函数」的闭表，靠约定维护
/// 就是靠自觉；前缀入表后，闭表锁可机械比对「表 ↔ 三层方法」（见
/// [`tests::routable_capabilities_and_forward_methods_stay_in_sync`]），漏改任一层即红。
pub(crate) const FORWARD_STORAGE: &str = "storage";

/// 宿主原语能力清单（**21 组** host-* WIT 接口，与 Linker 接线一一对应）
///
/// 注册表启动即全量登记为宿主原语提供者：能力对依赖检查恒可用，
/// 系统组件激活时可按名替换为 WASM 提供者。
///
/// 计数口径（复核）：v26 清单为 23 组，随后删 **2 组**——`host-session`
/// （会话原语域整 interface 退役）与 `host-terminal`（「宿主替插件往交互终端注入
/// 按键」的最后一处业务面入口：零消费者，且实现 100% 依赖会话域）——为 **21 组**；
/// 2026-10-09 主库收归再删 **1 组** `host-database`（主库由 wasm-core 管理、不给插件
/// 直接调用，双端 WIT 面退役）——故为 **20 组**：
/// 进程 3（host-pty / host-process / host-task）+ 网络 5（host-http / host-websocket /
/// host-mdns / host-peer / host-connection）+ 存储 3（host-plugin-database /
/// host-storage / host-fs）+ 宿主面 7（host-events / host-config / host-log /
/// host-timer / host-app / host-platform / host-crypto）+ 互调 2
/// （host-bus / host-api-call）。**只减不加**。
///
/// 消费方在桌面装配面（`manager/host.rs` 注册表装配）；移动形态不消费，
/// 单形态共享故保留 + 按形态豁免
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
const HOST_PRIMITIVE_CAPABILITIES: &[&str] = &[
    "host-storage",
    "host-database",
    "host-plugin-database",
    "host-connection",
    "host-events",
    "host-http",
    "host-fs",
    "host-config",
    "host-log",
    "host-bus",
    "host-api-call",
    "host-peer",
    "host-mdns",
    "host-platform",
    "host-timer",
    "host-process",
    "host-app",
    "host-websocket",
    "host-pty",
    "host-task",
    "host-crypto",
];

/// 内建可路由行：`(能力名, 路由方法前缀, 该能力接口要求组件导出的全部函数)`
///
/// 只有「端口与真源都在内核/宿主内」的能力才有内建行（当前仅 `host-storage`——端口
/// 住宿主 `host_api/sqlite_ports.rs`）。**能力域行一律自报**（`wasmnest-host-kit` 的
/// 路由词汇自报面；`host-mdns` 见 `wasmnest-discovery-engine::routing`），故内核源码里
/// 不再出现任何能力域的字面量（迁移后）。

/// 可路由能力表（**闭表**）：内建行 ∪ 能力域自报行（按能力名字典序）
///
/// 三个分量的关系是强制的，缺一即错：
/// - 能力名 = 依赖检查用的能力标识（必须是 [`HOST_PRIMITIVE_CAPABILITIES`] 里的一项）
/// - 路由方法前缀 = 三层路由方法族的共同命名前缀（见 [`FORWARD_STORAGE`]）
/// - 导出函数表 = 组件同形导出的**全部**函数（**全命中**才认定组件提供该能力，
///   少一个即视为未提供）
///
/// 新增一组能力 = 能力域自报一条 [`wasmnest_host_kit::RoutableCapability`] + 实现
/// [`CapabilityTarget`] 的一组方法 + 能力域端口声明 `forward_<prefix>_*`；漏改任一层由
/// [`tests::routable_capabilities_and_forward_methods_stay_in_sync`] 点名。
///
/// 现状：内建 `host-storage` + 自报 `host-mdns`（随能力域 crate 化扩表；词汇在
/// 迁该 crate 自持）。其余已迁出的能力域（peer / websocket / http / database）
/// **有意不入表**：它们的真源按调用方 `plugin_id` 分区，而转发链路当前只传参数
/// 不传调用方身份，路由过去会串命名空间——扩表须先修身份传递
/// （调用方身份转发修复前，本族方法拿不到真实调用方身份）。
///
/// **为什么是函数而不是 `const`**：自报行由 inventory 静态在装配期汇集（与能力模块
/// 白名单、域端口装配器同范式），只能运行期求值。内核自身的测试二进制不链能力域
/// ⇒ 只剩内建行（合法形态；宿主侧锁负责断言自报行到场）。
pub(crate) fn routable_capabilities() -> Vec<(&'static str, &'static str, &'static [&'static str])>
{
    // 内建行就地构造：表项是 `contract::export_item` 的派生值（含版本后缀），
    // `const` 上下文不可用；自报行同为例（inventory 装配期汇集），两者形态一致。
    let mut table: Vec<(&'static str, &'static str, &'static [&'static str])> =
        vec![(CAP_HOST_STORAGE, FORWARD_STORAGE, storage_exports())];
    table.extend(
        wasmnest_host_kit::collected_routable_capabilities()
            .into_iter()
            .map(|route| (route.capability, route.forward_prefix, route.exports)),
    );
    table.sort_by_key(|(capability, _, _)| *capability);
    table
}

/// 仅探测不路由的能力（探测面 = 可路由 ∪ 本表）
///
/// `probe_exported_capabilities` 探测两张表的并集（**可路由 ⊆ 可探测**由构造保证，
/// 不再靠两份表各写一遍——旧形态两份表都列了 `host-storage`，加能力时极易只改一处）。
///
/// 本表的能力**不进注册表路由**：`auth-policy` 的消费方是宿主中间件而非插件
/// import，注册为路由提供者会让任意插件接管认证策略，语义错误。
/// 仅探测能力表（`(能力名, 导出函数表)`）——表项经 [`crate::contract::export_item`] 派生
fn probe_only_capabilities() -> &'static [(&'static str, &'static [&'static str])] {
    static TABLE: OnceLock<Vec<(&'static str, &'static [&'static str])>> = OnceLock::new();
    TABLE
        .get_or_init(|| {
            let exports: &'static [&'static str] =
                Box::leak(Box::new([crate::contract::export_item(
                    "auth-policy",
                    "verify-device-token",
                )]));
            vec![(CAP_AUTH_POLICY, exports)]
        })
        .as_slice()
}

// ==================== 能力注册表 ====================

/// 能力提供者（二选一装配）
///
/// 消费方在桌面装配面（`manager/host.rs` 注册表装配）；移动形态不消费，
/// 单形态共享故保留 + 按形态豁免
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
enum CapabilityProvider {
    /// 宿主 Rust 原语（桌面 `src-tauri/src/plugin/*`、移动 `host_domains/`
    /// 现状直连实现）
    HostPrimitive,
    /// WASM 系统组件实例（host-side 转发目标；窄端口，不知道调用模型）
    SystemComponent {
        plugin_id: String,
        target: Arc<dyn CapabilityTarget>,
    },
}

/// 能力注册表：能力名 → 提供者
///
/// std RwLock：临界区仅 map 读/写（不跨 await 持锁），wasm host 同步
/// 调用栈内可直接读（宿主函数非 async）。
///
/// 消费方在桌面装配面（`manager/host.rs` 注册表装配）；移动形态不消费，
/// 单形态共享故保留 + 按形态豁免
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub struct CapabilityRegistry {
    providers: RwLock<HashMap<String, CapabilityProvider>>,
}

#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
impl CapabilityRegistry {
    /// 创建并预登记全部宿主原语能力
    pub fn new() -> Self {
        let providers = HOST_PRIMITIVE_CAPABILITIES
            .iter()
            .map(|name| (name.to_string(), CapabilityProvider::HostPrimitive))
            .collect();
        Self {
            providers: RwLock::new(providers),
        }
    }

    /// 能力是否已有提供者（依赖检查用；未知能力名 = 无提供者）
    pub fn is_available(&self, name: &str) -> bool {
        let providers = self.providers.read().unwrap_or_else(|e| e.into_inner());
        providers.contains_key(name)
    }

    /// 返回依赖清单中未装配的能力名（依赖缺失报错用）
    pub fn missing(&self, dependencies: &[String]) -> Vec<String> {
        let providers = self.providers.read().unwrap_or_else(|e| e.into_inner());
        dependencies
            .iter()
            .filter(|dep| !providers.contains_key(dep.as_str()))
            .cloned()
            .collect()
    }

    /// 注册系统组件为能力提供者（替换宿主原语，二选一装配）
    ///
    /// 仅可路由能力可注册；未知/未接入路由的能力名拒绝并告警
    /// （注册了也无人转发，属于部署错误）。
    pub fn register_system_component(
        &self,
        name: &str,
        plugin_id: &str,
        target: Arc<dyn CapabilityTarget>,
    ) -> crate::Result<()> {
        if !is_routable(name) {
            return Err(crate::AppError::Plugin(format!(
                "capability {} is not routable (cannot register system component provider)",
                name
            )));
        }
        let mut providers = self.providers.write().unwrap_or_else(|e| e.into_inner());
        tracing::info!(
            capability = %name,
            plugin_id = %plugin_id,
            "[CapabilityRegistry] 能力切换为系统组件提供者（host-side 转发）"
        );
        providers.insert(
            name.to_string(),
            CapabilityProvider::SystemComponent {
                plugin_id: plugin_id.to_string(),
                target,
            },
        );
        Ok(())
    }

    /// 能力回落宿主原语（仅当前提供者确为该插件时生效）
    ///
    /// 用于系统组件停用/trap 自愈；条件判断防重建竞态误撤新实例的注册。
    pub fn revert_to_host(&self, name: &str, plugin_id: &str) {
        let mut providers = self.providers.write().unwrap_or_else(|e| e.into_inner());
        let dominated = matches!(
            providers.get(name),
            Some(CapabilityProvider::SystemComponent { plugin_id: pid, .. }) if pid == plugin_id
        );
        if dominated {
            tracing::info!(
                capability = %name,
                plugin_id = %plugin_id,
                "[CapabilityRegistry] 能力回落为宿主原语提供者"
            );
            providers.insert(name.to_string(), CapabilityProvider::HostPrimitive);
        }
    }

    /// 撤销某系统组件的全部能力提供（停用/重建前清理）
    pub fn revert_all_from(&self, plugin_id: &str) {
        let names: Vec<String> = {
            let providers = self.providers.read().unwrap_or_else(|e| e.into_inner());
            providers
                .iter()
                .filter_map(|(name, p)| match p {
                    CapabilityProvider::SystemComponent { plugin_id: pid, .. }
                        if pid == plugin_id =>
                    {
                        Some(name.clone())
                    }
                    _ => None,
                })
                .collect()
        };
        for name in names {
            self.revert_to_host(&name, plugin_id);
        }
    }

    /// 查询路由目标：能力当前由系统组件提供且调用方非提供者自身时，
    /// 返回（提供者插件 ID, 转发目标）
    ///
    /// 自调用返回 None（走宿主原语，避免实例重入自锁）。
    fn system_component_instance(
        &self,
        name: &str,
        caller_plugin_id: &str,
    ) -> Option<(String, Arc<dyn CapabilityTarget>)> {
        let providers = self.providers.read().unwrap_or_else(|e| e.into_inner());
        match providers.get(name) {
            Some(CapabilityProvider::SystemComponent { plugin_id, target })
                if plugin_id != caller_plugin_id =>
            {
                Some((plugin_id.clone(), target.clone()))
            }
            _ => None,
        }
    }

    /// 提供者形态（测试断言用）："host" / "system:<plugin_id>" / "none"
    // 无 cfg(test)：host_api::context::CapabilityProvider trait impl（非 test 构建
    // 编译）委托它，不能随测试门控（既定裁决）
    pub(crate) fn provider_kind(&self, name: &str) -> String {
        let providers = self.providers.read().unwrap_or_else(|e| e.into_inner());
        match providers.get(name) {
            Some(CapabilityProvider::HostPrimitive) => "host".to_string(),
            Some(CapabilityProvider::SystemComponent { plugin_id, .. }) => {
                format!("system:{}", plugin_id)
            }
            None => "none".to_string(),
        }
    }
}

/// host_api 侧能力消费端口实现（接口隔离）：`host_api::context::CapabilityProvider`
/// 由本注册表实现——宿主上下文持有 `Arc<dyn CapabilityProvider>`，host_api 只经 trait
/// 消费能力路由（`forward_*` 与访问器），不接触具体类型；manager 侧直连具体类型
/// （方向合法）。
impl crate::host_api::context::CapabilityProvider for CapabilityRegistry {
    fn is_available(&self, name: &str) -> bool {
        CapabilityRegistry::is_available(self, name)
    }
    fn missing(&self, dependencies: &[String]) -> Vec<String> {
        CapabilityRegistry::missing(self, dependencies)
    }
    fn register_system_component(
        &self,
        name: &str,
        plugin_id: &str,
        target: Arc<dyn CapabilityTarget>,
    ) -> crate::Result<()> {
        CapabilityRegistry::register_system_component(self, name, plugin_id, target)
    }
    fn revert_to_host(&self, name: &str, plugin_id: &str) {
        CapabilityRegistry::revert_to_host(self, name, plugin_id)
    }
    fn revert_all_from(&self, plugin_id: &str) {
        CapabilityRegistry::revert_all_from(self, plugin_id)
    }
    fn system_component_instance(
        &self,
        name: &str,
        caller_plugin_id: &str,
    ) -> Option<(String, Arc<dyn CapabilityTarget>)> {
        CapabilityRegistry::system_component_instance(self, name, caller_plugin_id)
    }
    fn provider_kind(&self, name: &str) -> String {
        CapabilityRegistry::provider_kind(self, name)
    }
}

/// 能力是否可路由（系统组件可接管）
///
/// 消费方在桌面装配面（`manager/host.rs` 依赖检查）；移动形态不消费，
/// 单形态共享故保留 + 按形态豁免
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub(crate) fn is_routable(name: &str) -> bool {
    routable_capabilities()
        .iter()
        .any(|(cap, _, _)| *cap == name)
}

/// 探测组件实例导出的可路由能力（实例化时调用，全函数命中才算提供）
///
/// 以「可路由 + 仅探测」两张表的**并集**为准——仅探测能力（如 `auth-policy`）
/// 供宿主导航消费方直查，不进入注册表路由。可路由能力恒在探测面内（构造保证），
/// 否则宿主会在实例化期认定「本组件提供 X」，激活时却因不可路由被注册表拒绝。
pub(crate) fn probe_exported_capabilities(
    instance: &Instance,
    store: &mut Store<WasmPluginState>,
) -> Vec<String> {
    routable_capabilities()
        .into_iter()
        .map(|(cap, _, exports)| (cap, exports))
        .chain(probe_only_capabilities().iter().copied())
        .filter(|(_, exports)| {
            exports.iter().all(|name| {
                // ItemName 路径语法（见 EXPORT_* 注释）；解析失败即探测未命中
                match name.parse::<wasmtime::component::wit_parser::ItemName>() {
                    Ok(item) => instance.get_func(&mut *store, &item).is_some(),
                    Err(_) => false,
                }
            })
        })
        .map(|(name, _)| name.to_string())
        .collect()
}

// ==================== host-storage 转发（host_api/storage.rs 调用） ====================

/// `host-storage.get` 路由：系统组件提供时转发并返回结果；宿主原语提供时
/// 返回 None（调用方走现状路径）
pub(crate) fn forward_storage_get(
    cap: &dyn crate::host_api::context::CapabilityScope,
    caller_plugin_id: &str,
    key: &str,
) -> Option<Result<Option<String>, String>> {
    let (provider_id, target) = cap
        .capabilities()
        .system_component_instance(CAP_HOST_STORAGE, caller_plugin_id)?;
    let result = target.storage_get(key);
    Some(unwrap_forward_result(
        CAP_HOST_STORAGE,
        &provider_id,
        cap,
        result,
    ))
}

/// `host-storage.set` 路由（语义同 [`forward_storage_get`]）
pub(crate) fn forward_storage_set(
    cap: &dyn crate::host_api::context::CapabilityScope,
    caller_plugin_id: &str,
    key: &str,
    value: &str,
) -> Option<Result<(), String>> {
    let (provider_id, target) = cap
        .capabilities()
        .system_component_instance(CAP_HOST_STORAGE, caller_plugin_id)?;
    let result = target.storage_set(key, value);
    Some(unwrap_forward_result(
        CAP_HOST_STORAGE,
        &provider_id,
        cap,
        result,
    ))
}

/// `host-storage.delete` 路由（语义同 [`forward_storage_get`]）
pub(crate) fn forward_storage_delete(
    cap: &dyn crate::host_api::context::CapabilityScope,
    caller_plugin_id: &str,
    key: &str,
) -> Option<Result<(), String>> {
    let (provider_id, target) = cap
        .capabilities()
        .system_component_instance(CAP_HOST_STORAGE, caller_plugin_id)?;
    let result = target.storage_delete(key);
    Some(unwrap_forward_result(
        CAP_HOST_STORAGE,
        &provider_id,
        cap,
        result,
    ))
}

// ==================== host-mdns 转发（discovery 域能力端口调用） ====================
//
// 五条原语与 `host-storage` 同形：系统组件提供该能力时转发到它的同形导出，
// 否则返回 `None` 由能力域走本域引擎。**句柄类返回值（`browse` / `advertise`
// 的字符串 id）在提供者侧属于提供者自己的命名空间** —— 见
// 身份传递修复前，本族方法
// 只可能在「单调用方」场景下语义正确）。

/// `host-mdns.browse` 路由
///
/// `capability` 由**调用方**（宿主 adapter）取自词汇真源
/// （`wasmnest_discovery_engine::routing::CAPABILITY`）——内核不自持该字面量
/// （迁移后）。
///
/// 消费方在桌面装配面（`host_api.rs` mdns 再导出 → 桌面宿主 adapter）；移动形态
/// 不消费（mdns 直连发现引擎），单形态共享故保留 + 按形态豁免
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub fn forward_mdns_browse(
    cap: &dyn crate::host_api::context::CapabilityScope,
    capability: &str,
    caller_plugin_id: &str,
    service_type: &str,
) -> Option<Result<String, String>> {
    let (provider_id, target) = cap
        .capabilities()
        .system_component_instance(capability, caller_plugin_id)?;
    let result = target.mdns_browse(service_type);
    Some(unwrap_forward_result(capability, &provider_id, cap, result))
}

/// `host-mdns.stop-browse` 路由（语义同 [`forward_mdns_browse`]）
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub fn forward_mdns_stop_browse(
    cap: &dyn crate::host_api::context::CapabilityScope,
    capability: &str,
    caller_plugin_id: &str,
    browser_id: &str,
) -> Option<Result<bool, String>> {
    let (provider_id, target) = cap
        .capabilities()
        .system_component_instance(capability, caller_plugin_id)?;
    let result = target.mdns_stop_browse(browser_id);
    Some(unwrap_forward_result(capability, &provider_id, cap, result))
}

/// `host-mdns.advertise` 路由（语义同 [`forward_mdns_browse`]）
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub fn forward_mdns_advertise(
    cap: &dyn crate::host_api::context::CapabilityScope,
    capability: &str,
    caller_plugin_id: &str,
    config_json: &str,
) -> Option<Result<String, String>> {
    let (provider_id, target) = cap
        .capabilities()
        .system_component_instance(capability, caller_plugin_id)?;
    let result = target.mdns_advertise(config_json);
    Some(unwrap_forward_result(capability, &provider_id, cap, result))
}

/// `host-mdns.stop-advertise` 路由（语义同 [`forward_mdns_browse`]）
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub fn forward_mdns_stop_advertise(
    cap: &dyn crate::host_api::context::CapabilityScope,
    capability: &str,
    caller_plugin_id: &str,
    advertise_id: &str,
) -> Option<Result<bool, String>> {
    let (provider_id, target) = cap
        .capabilities()
        .system_component_instance(capability, caller_plugin_id)?;
    let result = target.mdns_stop_advertise(advertise_id);
    Some(unwrap_forward_result(capability, &provider_id, cap, result))
}

/// `host-mdns.is-advertising` 路由（语义同 [`forward_mdns_browse`]）
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub fn forward_mdns_is_advertising(
    cap: &dyn crate::host_api::context::CapabilityScope,
    capability: &str,
    caller_plugin_id: &str,
    advertise_id: &str,
) -> Option<Result<bool, String>> {
    let (provider_id, target) = cap
        .capabilities()
        .system_component_instance(capability, caller_plugin_id)?;
    let result = target.mdns_is_advertising(advertise_id);
    Some(unwrap_forward_result(capability, &provider_id, cap, result))
}

/// 转发结果解包：guest 返回的 `Err(string)`（WIT result 内层）原样透传；
/// **传输层失败**（trap / 超时 / 属主已停 / 应答形态不符）隔离为调用方错误结果 +
/// 能力回落宿主原语（trap 隔离不扩散 + 自愈 + 环依赖有界失败）
fn unwrap_forward_result<T>(
    capability: &str,
    provider_id: &str,
    cap: &dyn crate::host_api::context::CapabilityScope,
    result: Result<Result<T, String>, String>,
) -> Result<T, String> {
    match result {
        Ok(inner) => inner,
        Err(e) => {
            tracing::error!(
                capability = %capability,
                plugin_id = %provider_id,
                error = %e,
                "[CapabilityRegistry] 系统组件能力调用失败（传输错误已隔离，含超时兜底），能力回落宿主原语"
            );
            cap.capabilities().revert_to_host(capability, provider_id);
            Err(format!("system component capability call failed: {}", e))
        }
    }
}

// ==================== Tests ====================

#[cfg(test)]
#[path = "../tests/manager/capability/tests.rs"]
pub(crate) mod tests;
