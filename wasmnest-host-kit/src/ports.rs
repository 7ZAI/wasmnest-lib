//! 宿主能力端口：能力 crate 与宿主之间的**唯一**边界
//!
//! ## 为什么只有一个 marker trait
//!
//! [`crate::state::WasmPluginState`] 必须住在本 crate（能力 crate 要能命名它，
//! 否则 `add_to_linker::<S, D>` 的单态 `S` 命名不了 ⇒ Cargo 环路）。但它的宿主
//! 上下文字段不能是宿主的 `WasmHostContext` 具体类型——那会把整个宿主（tauri、
//! 数据库、授权闸门…）拖进机制内核。
//!
//! 折中：**状态里存 `Arc<dyn HostPorts>`（本 trait 无方法，只有向下转型出口）**。
//!
//! - **留在宿主的能力域**（core 面）：`impl … Host for WasmPluginState` 块本身就在
//!   宿主 crate 内，直接向下转型回 `&WasmHostContext` 继续用既有 13 个窄 scope，
//!   零改动语义；
//! - **迁出的能力域**（`packages/wasmnest-*` crate）：**不碰向下转型**，改为自声明窄端口
//!   trait（照 `wasmnest-server-base::ports` 先例：消费方声明端口，宿主 adapter
//!   实现），拿到的是它真正消费的那几个方法，而不是整个上帝对象。
//!
//! ## 域端口的下发通道（[`HostPorts::domain_ports`]）
//!
//! 迁出的能力域在本 crate 内跑 `impl … Host for WasmPluginState`，它**拿不到**
//! 宿主上下文（那正是向下转型禁令的目的），只能经两种方式要端口：
//!
//! 1. **进程级装配**（[`install_ports` 语义，各能力域自持）：开机装一次，之后全局
//!    取用。适合「端口与进程同生命周期」的场景（mdns 的共享守护即如此）。
//! 2. **实例级下发**（本方法）：宿主把「与本插件实例同一份宿主上下文绑定」的端口
//!    挂在上下文上，能力域经 `self.host` 取回。
//!
//! **为什么必须有第 2 条**：一个进程里可以有多份宿主上下文（无头测试每个用例一份、
//! 多实例并行），它们各有各的权限管理器与消息总线。第 1 条只有一格，先装者胜出 ⇒
//! 多上下文场景下能力域会读到**别的上下文**的端口（权限判定错库、事件投错总线）。
//! 第 2 条把「哪个上下文」这个决定权交回实例，能力域代码与上下文数量无关。
//!
//! ## 红线
//!
//! 本 trait **不得**新增任何业务方法（那会让机制内核变成业务容器）。新增能力域的
//! 端口 trait 请声明在该能力域自己的 crate 里；本方法只传递
//! **不透明容器**（`Arc<dyn Any>`），kit 不认识任何域端口的类型。

use std::any::Any;
use std::sync::Arc;

/// 宿主能力端口（机制面标记 trait）
///
/// 实现方是各端宿主的上下文聚合对象（桌面端当前为 `WasmHostContext`）。
/// 本 trait **只有向下转型出口与域端口下发**，不承载任何业务方法——见模块文档
/// 「为什么只有一个 marker trait」。
pub trait HostPorts: Send + Sync + 'static {
    /// 向下转型出口：让**留在宿主内**的实现块取回具体上下文类型
    ///
    /// 迁出的能力域不应用本方法（它们自声明窄端口，见模块文档）。
    fn as_any(&self) -> &dyn Any;

    /// 向下转型出口（可变版）
    fn as_any_mut(&mut self) -> &mut dyn Any;

    /// 诊断用实际类型名（向下转型失败时填入错误串）
    ///
    /// `Any` 无法从 `TypeId` 反查名字，而trait object 的 `type_name_of_val` 只会给出
    /// 擦除后的 `dyn ...::HostPorts`；因此留一个可覆盖的诊断入口：宿主若愿意，
    /// 在自己的 `HostPorts` 实现里返回具体上下文类型名（`type_name::<Self>()`）。
    /// 缺省值就是诚实描述（**不再伪造具体类型**）。这是诊断辅助，不是业务方法。
    fn diagnostic_type_name(&self) -> &'static str {
        "<type-erased dyn wasmnest_host_kit::ports::HostPorts>"
    }
    /// 实例级能力域端口下发（可选）
    ///
    /// 宿主把**与本插件实例同一份上下文绑定**的窄端口挂在上下文上。本方法是
    /// **擦除视图**（域名字符串 → 不透明容器），供 [`domain_ports`] 做类型化还原；
    /// 能力域自己的取用口径一律走 [`domain_ports`] + [`PortKey`]（issue #19：
    /// 字符串 key 只留在这一层，装配 / 取用两侧由 `PortKey<T>` 在编译期对齐类型）。
    ///
    /// 返回 `None` = 本上下文未为该域装配端口 ⇒ 调用方按各能力域自己的兜底口径
    /// 处理（进程级装配，见模块文档两条通道的分工），**不得**静默当成「无该能力」。
    fn domain_ports(&self, _domain: &str) -> Option<Arc<dyn Any + Send + Sync>> {
        None
    }
}

// ==================== 强类型端口槽（issue #19） ====================
//
// 背景：原先装配用 `set_domain_ports("http", Arc<dyn Any>)`、取用用
// `downcast_domain_ports::<Arc<dyn HttpPorts>>(...)`——两侧都靠字符串 + 运行期
// 下转型，错名 / 错型只会在**运行期**退化成「取不到 → 回落进程级端口」，与
// 「端口缺席 fail-visible」相悖。现在装配与取用共用 `PortKey<T>`：`T` 就是该域
// 的端口 trait object 类型，错型在编译期被挡住；重复装配显性 panic（见
// [`DomainPortSlots::install`]）。

use core::fmt;
use core::marker::PhantomData;

/// 域端口槽的**强类型 key**
///
/// 每个能力域在自己的 crate 里声明一条常量，装配方与取用方都用它：
///
/// ```ignore
/// // 能力域 crate（`common-host` 面）
/// pub const PORTS_KEY: PortKey<dyn HttpPorts> = PortKey::new(DOMAIN);
///
/// // 宿主装配
/// ctx.set_domain_ports(HttpPorts::PORTS_KEY, ports);
///
/// // 能力域取用
/// wasmnest_host_kit::ports::domain_ports(state.host.as_ref(), PORTS_KEY)
/// ```
///
/// `T` 只能是 `dyn 域端口 trait`：这样「装进去的类型」与「取出来的类型」是同一个
/// 类型参数，写错型编译不过。`PortKey` 是 `Copy` 的零尺寸载体，`domain` 字段只用于
/// 诊断与 `HostPorts::domain_ports` 的擦除视图。
pub struct PortKey<T: ?Sized + Send + Sync + 'static> {
    domain: &'static str,
    _marker: PhantomData<T>,
}

impl<T: ?Sized + Send + Sync + 'static> PortKey<T> {
    /// 以域名单构造（`const`：能力域可直接声明为常量，零运行期开销）
    pub const fn new(domain: &'static str) -> Self {
        Self {
            domain,
            _marker: PhantomData,
        }
    }

    /// 域名（诊断 / 擦除视图用；**不是**取用判据）
    pub const fn domain(&self) -> &'static str {
        self.domain
    }
}

impl<T: ?Sized + Send + Sync + 'static> Clone for PortKey<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: ?Sized + Send + Sync + 'static> Copy for PortKey<T> {}

impl<T: ?Sized + Send + Sync + 'static> fmt::Debug for PortKey<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortKey")
            .field("domain", &self.domain)
            .field("port_type", &std::any::type_name::<T>())
            .finish()
    }
}

/// 槽载荷：把 `Arc<T>`（`T` 可能是 `dyn 域端口`）包成 `Sized`，才能存进
/// `Arc<dyn Any + Send + Sync>` 擦除表。kit 仍不认识任何域端口类型（红线）。
struct PortSlot<T: ?Sized + Send + Sync + 'static>(Arc<T>);

/// 实例级端口槽表（`WasmHostContext` 的 `domain_ports` 字段负载）
///
/// 三条不变量：
/// - **装配强类型**：只能经 [`Self::install`] + [`PortKey`]，类型由 key 钉死；
/// - **重复装配 fail-visible**：后写覆盖改为 panic（装配期编程错误，见
///   [`Self::install`]）——不再靠「装配点只有一个」的注释约定；
/// - **取用强类型**：[`Self::get`] 只认同一条 key，取不到才回落到各域自己的
///   兜底口径（进程级装配 → 该域 `ports()` 的 fail-visible panic）。
#[derive(Default)]
pub struct DomainPortSlots {
    slots: std::sync::RwLock<std::collections::HashMap<&'static str, Arc<dyn Any + Send + Sync>>>,
}

impl DomainPortSlots {
    /// 空槽表
    pub fn new() -> Self {
        Self::default()
    }

    /// 装配某域的实例级端口（生产与无头测试共用此入口）
    ///
    /// # Panics
    ///
    /// 同一域**重复装配**时 panic 并点名（旧实现是后写覆盖）。这是**装配期编程
    /// 错误**：两个装配点写同一域，谁后写取决于调用顺序 ⇒ 多上下文场景下端口会
    /// 静默错绑（权限判定错库、事件投错总线），比启动即炸难诊断得多。
    /// 需要替换（无头测试在用例内换端口）时先 [`Self::clear`] 或新建上下文。
    pub fn install<T: ?Sized + Send + Sync + 'static>(&self, key: PortKey<T>, ports: Arc<T>) {
        let mut slots = self.slots.write().unwrap_or_else(|e| e.into_inner());
        if slots.contains_key(key.domain()) {
            panic!(
                "domain ports for `{}` (`{}`) installed twice — assembly must install each domain exactly once per host context",
                key.domain(),
                std::any::type_name::<T>()
            );
        }
        slots.insert(key.domain(), Arc::new(PortSlot(ports)));
    }

    /// 取某域的实例级端口（未装配 ⇒ `None`；类型不符 ⇒ `None`，由调用方按兜底口径处理）
    pub fn get<T: ?Sized + Send + Sync + 'static>(&self, key: PortKey<T>) -> Option<Arc<T>> {
        let slots = self.slots.read().unwrap_or_else(|e| e.into_inner());
        let raw = slots.get(key.domain())?;
        Arc::clone(raw)
            .downcast::<PortSlot<T>>()
            .ok()
            .map(|slot| Arc::clone(&slot.0))
    }

    /// 擦除视图（`HostPorts::domain_ports` 的落点 / 诊断用）
    pub fn raw(&self, domain: &str) -> Option<Arc<dyn Any + Send + Sync>> {
        self.slots
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(domain)
            .map(Arc::clone)
    }

    /// 清空某域（无头测试在用例内换端口；生产不调用）
    pub fn clear(&self, domain: &str) {
        self.slots
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(domain);
    }
}

impl fmt::Debug for DomainPortSlots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slots = self.slots.read().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("DomainPortSlots")
            .field("domains", &slots.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// 从宿主上下文取某域的实例级端口（**强类型**，issue #19）
///
/// 能力域侧的唯一取用入口：`domain_ports(state.host.as_ref(), PORTS_KEY)`。
/// 取不到（未装配 / key 与装配时不一致）返回 `None`，由各域按自己的兜底口径
/// 处理——典型是回落到进程级装配（`<域>::ports()`），而那个函数在未装配时
/// **panic 点名**，不会静默降级成空实现。
pub fn domain_ports<T: ?Sized + Send + Sync + 'static>(
    host: &dyn HostPorts,
    key: PortKey<T>,
) -> Option<Arc<T>> {
    let raw = host.domain_ports(key.domain())?;
    raw.downcast::<PortSlot<T>>()
        .ok()
        .map(|slot| Arc::clone(&slot.0))
}

/// 向下转型到具体宿主上下文类型（类型不符即**显性失败**）
///
/// 绝不返回 `Option` 静默降级：一个未装配的宿主上下文若以「拿不到上下文」的面貌
/// 继续跑，等于让该能力域以空转姿态出现在插件 import 集里（fail-visible 反例）。
///
/// # Panics
/// 类型不符时 panic 并带上期望/实际类型名。这是**装配期**编程错误（宿主没为本能力
/// 域实现端口 / 状态被塞进了别的上下文），不是运行期可恢复故障。
pub fn downcast_host<P: 'static>(ports: &dyn HostPorts) -> &P {
    match ports.as_any().downcast_ref::<P>() {
        Some(ctx) => ctx,
        None => panic!(
            "{}",
            crate::HostKitError::HostPortUnavailable {
                expected: std::any::type_name::<P>(),
                actual: ports.diagnostic_type_name(),
            }
        ),
    }
}

/// 向下转型到具体宿主上下文类型（可变版；语义同 [`downcast_host`]）
///
/// # Panics
/// 类型不符时 panic，见 [`downcast_host`]。
pub fn downcast_host_mut<P: 'static>(ports: &mut dyn HostPorts) -> &mut P {
    // 先取实际类型名再可变借用：闭包里再借用 `ports` 会与 `as_any_mut` 的可变借用冲突
    let actual = ports.diagnostic_type_name();
    match ports.as_any_mut().downcast_mut::<P>() {
        Some(ctx) => ctx,
        None => panic!(
            "{}",
            crate::HostKitError::HostPortUnavailable {
                expected: std::any::type_name::<P>(),
                actual,
            }
        ),
    }
}
/// 「实例级缺席 → 进程级装配」兜底的**显式登记表**（issue #19 第三条）
///
/// ## 为什么允许兜底
///
/// 端宿主开机期同时装两条通道：实例级（`PortKey` 槽，与本插件实例同一份上下文
/// 绑定）与进程级（`<域>::install_ports`，与进程同生命周期，供传输面 / 端点通道 /
/// 引擎内部等**没有宿主上下文**的调用方使用）。实例级缺席时回落到进程级仍指向
/// **同一份 adapter**，不会读到别人的权限管理器或总线，故保留；两条都缺席时该域
/// `ports()` **panic 并点名**（fail-visible），不会静默降级成空实现。
///
/// ## 登记要求
///
/// 未登记在此的域**不得**回落到进程级：一个不在表里的域若出现 `None => ports::ports()`
/// 形态，说明它的端口语义与「单例适配器」不同构（可能带实例状态），回落会静默错绑。
/// 新增域时必须在这里登记 + 写明理由（复审可见）。
///
/// 判据：`src/ports.rs` 的 `process_fallback_domains_are_sorted_and_unique` 单测。
pub const PROCESS_FALLBACK_DOMAINS: &[(&str, &str)] = &[
    (
        "audio",
        "桌面音频采集端口：采集线程走进程级 hub，实例级只补权限判定面",
    ),
    (
        "browser",
        "渲染后端进程与端口随进程单例（sidecar 句柄），实例级只补闸门",
    ),
    (
        "http",
        "出站代理 adapter 无实例状态（权限判定在域函数入参里）",
    ),
    (
        "peer",
        "对等网络引擎状态随进程（libp2p swarm 单例），端口只做请求转发",
    ),
    (
        "pty",
        "PTY 会话表与读线程随进程，端口只做权限判定与宿主 IO 转发",
    ),
    (
        "stt",
        "本地识别引擎（模型缓存 / 任务表）随进程单例，端口只转发宿主事实",
    ),
    (
        "tunnel",
        "隧道管理器随进程单例（服务引用计数），端口只转发宿主事实",
    ),
    (
        "websocket",
        "出站连接表 / 服务端端点表随进程，端口只做权限判定与帧投递",
    ),
];

// ==================== 强类型端口槽判据（issue #19） ====================
//
// 三条路径必须各有用例：错名 / 错型 / 重复装配。前两条在**编译期**被 `PortKey<T>`
// 挡住（装错了写不出来），故这里验证的是「即使有人绕过（错名 key、擦除表里塞了
// 别的类型）也只会得到 None，由调用方按 fail-visible 兜底处理」，而不是拿到一个
// 静默降级的错端口。

#[cfg(test)]
mod typed_slot_tests {
    use super::*;

    /// 测试用域端口 trait（A / B 是两个**互不兼容**的端口类型）
    trait PortA: Send + Sync {
        fn id(&self) -> &'static str;
    }
    trait PortB: Send + Sync {
        fn id(&self) -> &'static str;
    }

    struct A;
    impl PortA for A {
        fn id(&self) -> &'static str {
            "a"
        }
    }

    struct B;
    impl PortB for B {
        fn id(&self) -> &'static str {
            "b"
        }
    }

    const KEY_A: PortKey<dyn PortA> = PortKey::new("domain-a");

    /// 正路：装什么类型就取什么类型（`Arc<dyn Trait>` 同一份对象）
    #[test]
    fn install_then_get_returns_same_object() {
        let slots = DomainPortSlots::new();
        slots.install(KEY_A, Arc::new(A) as Arc<dyn PortA>);
        let got = slots.get(KEY_A).expect("装过就必须取得到");
        assert_eq!(got.id(), "a");
        assert!(slots.raw("domain-a").is_some(), "擦除视图也应可见");
    }

    /// 错名：域名不同的 key 取不到（不得跨域命中）
    #[test]
    fn wrong_domain_key_misses() {
        let slots = DomainPortSlots::new();
        slots.install(KEY_A, Arc::new(A) as Arc<dyn PortA>);
        let other = PortKey::<dyn PortA>::new("domain-b");
        assert!(slots.get(other).is_none(), "错名必须取不到（不得跨域命中）");
        assert!(slots.get(KEY_A).is_some(), "正面锚点：本源 key 在位");
    }

    /// 错型：同名域但换一个端口类型 ⇒ 取不到（装配期拿错类型不会静默返回错端口）
    #[test]
    fn wrong_type_key_misses() {
        let slots = DomainPortSlots::new();
        slots.install(KEY_A, Arc::new(A) as Arc<dyn PortA>);
        let wrong_type = PortKey::<dyn PortB>::new("domain-a");
        assert!(
            slots.get(wrong_type).is_none(),
            "同名域换了端口类型必须取不到（类型不符 = 未装配，由调用方 fail-visible 兜底）"
        );
    }

    /// 重复装配：显性 panic 并点名域（旧实现是后写覆盖）
    #[test]
    #[should_panic(expected = "installed twice")]
    fn duplicate_install_panics_naming_the_domain() {
        let slots = DomainPortSlots::new();
        slots.install(KEY_A, Arc::new(A) as Arc<dyn PortA>);
        slots.install(KEY_A, Arc::new(A) as Arc<dyn PortA>);
    }

    /// 兜底登记表：域名升序且不重复（复审可比对；新增域必须登记理由）
    #[test]
    fn process_fallback_domains_are_sorted_and_unique() {
        let domains: Vec<&str> = PROCESS_FALLBACK_DOMAINS.iter().map(|(d, _)| *d).collect();
        let mut sorted = domains.clone();
        sorted.sort_unstable();
        assert_eq!(domains, sorted, "登记表必须按域名升序（便于逐条对表）");
        let mut deduped = domains.clone();
        deduped.dedup();
        assert_eq!(domains, deduped, "登记表不得重复登记同一域");
        for (domain, reason) in PROCESS_FALLBACK_DOMAINS {
            assert!(!reason.trim().is_empty(), "域 `{domain}` 必须写明兜底理由");
        }
        assert!(domains.contains(&"websocket") && domains.contains(&"http"));
    }

    /// 回收后可以重装（无头测试在用例内换端口的口径）
    #[test]
    fn clear_allows_reinstall() {
        let slots = DomainPortSlots::new();
        slots.install(KEY_A, Arc::new(A) as Arc<dyn PortA>);
        slots.clear("domain-a");
        assert!(slots.get(KEY_A).is_none());
        slots.install(KEY_A, Arc::new(A) as Arc<dyn PortA>);
        assert!(slots.get(KEY_A).is_some());
    }
}
