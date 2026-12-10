//! 配置模块（core-config）
//!
//! wasmtime Engine 构建参数与 Store 资源上限的单一配置面。
//!
//! 分层加载：编译期默认（[`defaults`]，与历史生产常量一致）< 配置文件
//! （应用配置目录 `wasm-core.json`，未知字段容忍）< 运行时覆盖
//! （[`crate::runtime::WasmRuntime::set_config`]，
//! 只影响覆盖后新建立的 Store——Engine 参数在构建期固化）。
//!
//! 单插件资源覆盖的「请求 + 安全上限钳制」在安全模块落地；
//! 本模块提供钳制机制 [`StoreLimits::clamped_within`]。
//!
//! wasmtime 定制面（引擎配置面）：写死与走默认的 knob 全部
//! 归入 [`EngineConfig::tuning`]（强类型 + serde + 校验），配置面够不着的原语
//! 经逃生舱 [`crate::runtime::EngineCustomizer`]；优先级链见
//! `manager/runtime.rs` 的 `build_engine_config`。

// ==================== 资源覆盖声明（纯钳制数据，中性单份） ====================

/// 单插件资源上限覆盖请求（单份化：原桌面 SDK 类型逐字 fork 与移动
/// 自持副本合一，本模块为唯一真源——与 WIT 无关的纯 serde 数据，属安全钳制
/// 机制的一部分；移动 manifest 现无 `resourceOverrides` 声明面，机制保留供
/// 宿主与未来 manifest 演进复用。绑定层在入口把 SDK 形状 JSON 往返转成本类型）
///
/// 四类上限（与 [`StoreLimits`] 同域：内存字节 / 表元素 / 实例数 / 内存数 /
/// 表数；燃料在 [`EngineConfig::tuning`]）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResourceOverrides {
    /// 单次导出调用燃料预算（指令数）；None = 继承
    pub fuel_per_call: Option<u64>,
    /// 线性内存上限（字节）；None = 继承
    pub max_memory_bytes: Option<usize>,
    /// 表元素上限；None = 继承
    pub max_table_entries: Option<usize>,
    /// 单 Store 核心实例数上限；None = 继承
    pub max_instances: Option<usize>,
    /// 单 Store 线性内存数量上限；None = 继承
    pub max_memories: Option<usize>,
    /// 单 Store 表数量上限；None = 继承
    pub max_tables: Option<usize>,
}
use serde::{Deserialize, Serialize};
use std::path::Path;

// ==================== 编译期默认值 ====================

/// 编译期默认值（转发）：真源在 `wasmnest-host-kit`（lib-split 时搬迁）。
///
/// 可见性由 kit 的 `pub mod` 收窄为 `pub(crate)`，使既有 `config::defaults::X`
/// 引用路径逐字不变——本仓库无根 workspace，改路径需连带 fixture 与
/// `EngineConfig` 推导处同步，收益不足以换取一次搬迁噪音。
///
/// **Engine 专属默认值不在此**（2026-10-14 上移）：`WASM_BACKTRACE_MAX_FRAMES`
/// 的唯一消费者就是本模块（`EngineConfig::default`），共享锚点只承载 Store 数据
/// 形态（`StoreLimits`）所需的值对象，不承载纯 Engine 参数。
pub(crate) use wasmnest_host_kit::limits::defaults;

/// WASM 内部调用栈 backtrace 最大帧数（Engine 构建参数，非 Store 上限）
///
/// trap（panic/栈溢出/燃料耗尽/内存越界）错误串携带插件内部函数调用链
/// （names section 函数名，release 构建即有），随 `AppError::Plugin` 进
/// error.log 与插件 Degraded 状态。wasmtime 48 的 backtrace 在 default features
/// 内（零编译成本），显式钉死 32 帧防止上游默认（20 帧）漂移。
///
/// 2026-10-14 自 `wasmnest-host-kit::limits::defaults` 上移：它的唯一消费者是
/// [`EngineConfig::default`]，与跨 crate 共享的 Store 值对象无关。
pub(crate) const WASM_BACKTRACE_MAX_FRAMES: u32 = 32;

/// 插件调试模式是否开启（dev 构建下读 `WASMNEST_PLUGIN_DEBUG`，非空即开）
///
/// 仅 `cfg!(debug_assertions)` 生效：release 构建忽略该变量（调试产物不会
/// 出现在 release 场景，见 `scripts/plugin-build.js` 与各插件 `build.js`）。
/// 调试模式是会话态开关，不新增持久化配置项。
///
/// **归属**（2026-10-14 自 `wasmnest-host-kit::limits` 上移，`pub`）：这是
/// **宿主 / 构建策略**（读进程环境 + 编译形态），不是 Store 值对象的一部分。
/// 判断权留在本模块（宿主装配与两端集成测试可直接消费）；机制锚点的
/// `StoreLimits` 只收显式传入的 `debug_mode`（`fuel_budget_for`），不再读环境。
pub fn plugin_debug_mode() -> bool {
    cfg!(debug_assertions)
        && std::env::var("WASMNEST_PLUGIN_DEBUG")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
}

// ==================== 配置结构 ====================

/// 内核配置（wasm-core）：Engine 构建参数 + Store 资源上限
///
/// serde 容器级 `default`：配置文件缺省字段回落到 [`defaults`]；
/// 未知字段容忍（serde 默认行为），配置面可向前演进。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreConfig {
    /// Engine 构建参数（Engine 构建后固化，运行时覆盖不影响已建 Engine）
    pub engine: EngineConfig,
    /// Store 资源上限（每次建立 Store 时读取快照，运行时覆盖即时生效）
    pub store: StoreLimits,
    /// 插件实例调用模型（灰度开关；实例级快照——实例创建/重建时读一次，
    /// 已运行实例不随开关热切，见 [`CallModel`]）
    pub call_model: CallModel,
    /// WASI 面开关（双端共享，见 [`WasiConfig`]）
    pub wasi: WasiConfig,
}

/// WASI（preview2 / preview3）装配开关
///
/// **用户裁决（2026-10-12）**：WASI 装配面住内核（`runtime::wasi`）、
/// 双端都可用且 **默认全开**；开 / 关交外部配置（宿主配置文件 / `set_config`），
/// 不再用形态 feature 表达「桌面有、移动无」。目的：worker 类别插件
/// 双端都要跑 wasm，接线必须双端同源。
///
/// **两副 linker 的消费口径不同**：主插件 linker 按 `enabled` + `p2` + `p3` 装
/// 两代接口；worker linker 只装 p3（worker 契约目标 = WASI 0.3，产物按
/// `wasm32-wasip3` 构建，wasip2 产物在实例化期失败）——`p2` 对 worker 面**无影响**。
///
/// 语义（与 [`EngineConfig`] 同类：**运行时构建期固化**）：
/// - 注册发生在构建 `WasmRuntime` 时（一次装进 linker），`set_config` 的运行期
///   覆盖对已建 linker **不生效**（同 Engine 参数，见 `WasmRuntime::set_config`
///   的 warn）；改这三项需重建运行时。
/// - 关闭 = 不注册对应接口：import 了它们的插件在实例化阶段即失败（缺 import
///   实现，fail-visible）；不 import 的插件不受影响（注册本惰性）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WasiConfig {
    /// WASI 面总开关（关 = p2/p3 一律不注册）
    pub enabled: bool,
    /// WASI preview2（wasm32-wasip2 插件：wasi:cli@0.2 / clocks / random / filesystem …）
    ///
    /// 只作用于**主插件** linker：worker linker 不装 p2（worker 契约目标是 wasip3）。
    pub p2: bool,
    /// WASI 0.3 / preview3（wasm32-wasip3 插件：wasi:cli@0.3 等）
    ///
    /// 同时是 worker 面的唯一 WASI 来源：关掉它 = worker 无任何 WASI（无 p2 退路）。
    pub p3: bool,
}

impl Default for WasiConfig {
    /// 默认全开（代码即默认值真源；配置文件缺省字段回落到这里）
    fn default() -> Self {
        Self {
            enabled: true,
            p2: true,
            p3: true,
        }
    }
}

/// 插件实例调用模型（灰度开关）
///
/// - [`CallModel::Mutex`]：现状——每实例一把 `Arc<Mutex<LoadedWasmPlugin>>`，
///   调用 = 抢锁 + `spawn_blocking` + `block_on_async`（锁持有到 guest 返回）
/// - [`CallModel::EventLoop`]：新——每实例一个常驻事件循环属主任务（唯一持
///   `&mut Store`），调用投递队列 + oneshot 结算
///
/// 语义：开关是**实例级快照**（建实例时读一次并存入装配条目）——Store 与实例
/// 绑定，热切会开出第二个 Store 入口（破坏单实例单 Store）。切换只影响此后重建 / 新激活的
/// 实例；`rebuild_wasm_instance` 按当前配置重建，即「reload 即切换」。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallModel {
    /// 每实例一把互斥锁（默认：验收前的回退窗口）
    #[default]
    Mutex,
    /// 每实例一个事件循环属主任务
    EventLoop,
}

impl CallModel {
    /// 诊断/日志用的稳定名字（与配置文件取值一致）
    /// 消费方在桌面装配面（`manager/host/wasm.rs` 日志字段）；移动形态不消费
    ///（移动 host 不经 host.rs 编排），单形态共享故保留 + 按形态豁免
    #[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Mutex => "mutex",
            Self::EventLoop => "event-loop",
        }
    }
}

/// Engine 构建参数
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineConfig {
    /// 燃料看门狗开关：guest 指令计数耗尽即 trap（宿主调用阻塞不消耗）
    pub consume_fuel: bool,
    /// WASM backtrace 最大帧数（见 [`WASM_BACKTRACE_MAX_FRAMES`]）
    pub wasm_backtrace_max_frames: u32,
    /// 线性内存预留量（字节）——估算的最大线性内存，须 >= store.max_memory_bytes
    /// （见 [`defaults::MAX_PLUGIN_MEMORY_BYTES`] 双重身份说明）
    pub(crate) memory_reservation_bytes: u64,
    /// 编译缓存开关：跨进程复用已编译产物（初始化失败降级为不缓存，不阻断运行时）
    pub(crate) compile_cache: bool,
    /// wasmtime 定制项：此前写死或走默认的引擎参数（[`EngineTuning`]）
    pub tuning: EngineTuning,
}

/// backtrace 细节级别（wasmtime `WasmBacktraceDetails` 的配置面镜像）
///
/// 不直接用 wasmtime 的类型：它是 serde 无 derive 的普通 enum，接进配置文件
/// 就要在本面自建词汇（取值 kebab-case，与 `call_model` 同风格）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum BacktraceDetails {
    /// 无条件解析调试信息（不依赖环境变量）
    Enable,
    /// 关闭细节解析：trap 错误串只剩函数名栈
    Disable,
    /// 条件解析：读 `WASMTIME_BACKTRACE_DETAILS` 环境变量（生产默认；插件调试
    /// 模式由宿主置该变量，见 [`EngineTuning::resolve`]）
    #[default]
    Environment,
}

/// Cranelift 代码生成优化等级（wasmtime `OptLevel` 的配置面镜像）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum OptLevel {
    /// 不优化：编译最快、运行最慢（调试插件 / CI 冷编译场景）
    None,
    /// 优化速度（wasmtime 默认）
    Speed,
    /// 优化速度与产物大小（内存受限设备 / AOT 缓存体积敏感场景）
    SpeedAndSize,
}

/// 引擎级性能剖析器（wasmtime `ProfilingStrategy` 的配置面镜像）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Profiling {
    /// 不开剖析器（默认）
    None,
    /// perf-map 文件格式（Linux `perf`）
    PerfMap,
    /// jitdump 文件格式（Linux `perf`）
    JitDump,
    /// VTune ittapi
    VTune,
}

/// wasmtime 引擎定制项（此前写死 / 从未被触碰的 knob 全部归入此节）
///
/// **两组语义，刻意不同**：
///
/// 1. **显式钉死组**（[`Self::component_model_async`] / [`Self::backtrace_details`] /
///    [`Self::memory_may_move`]）：内核原本就在每次构建 Engine 时显式设置它们，
///    默认值逐字等于历史字面量（零行为变更），且**恒调用** wasmtime API——不继承
///    上游默认，防止锁版升级时默认值漂移。
/// 2. **跟随默认组**（其余全部 `Option`）：内核从未触碰这些 knob，`None` 表示
///    **不调用该 API**，逐字继承 wasmtime 默认。这样把「可覆盖」开放出去的同时，
///    不把上游默认值变成我们的隐性依赖——升级（双端锁版）时不会出现
///    「没人配过却行为变了」。
///
/// 不含 `target` / `allocation_strategy(pooling)`：两者改地址空间布局与 target
/// 假设，不属机制中立项，不进配置文件；宿主仍可经逃生舱自担。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineTuning {
    /// 组件模型异步支持（wasip3 插件基线；关掉会让随包插件全部实例化失败，
    /// 故 [`CoreConfig::validate`] 硬拒 false）
    pub(crate) component_model_async: bool,
    /// trap 错误串的调试信息细节级别
    pub(crate) backtrace_details: BacktraceDetails,
    /// 线性内存是否允许搬移（`true` = 放弃「预留即硬顶、基址恒定」的优化，
    /// 增长退化为搬移路径）
    pub(crate) memory_may_move: bool,

    /// 为 JIT 产物生成 DWARF 调试信息（`None` = 不调用，跟随 wasmtime 默认 false）
    pub(crate) debug_info: Option<bool>,
    /// 生成原生栈展开信息（宿主栈回溯；`None` = 跟随 wasmtime 默认）
    pub(crate) native_unwind_info: Option<bool>,
    /// 多线程编译（`None` = 跟随 wasmtime 默认开启）
    pub parallel_compilation: Option<bool>,
    /// 代码生成优化等级（`None` = 跟随 wasmtime 默认 `speed`）
    pub(crate) opt_level: Option<OptLevel>,
    /// 引擎级剖析器（`None` = 不开）
    pub(crate) profiling: Option<Profiling>,
    /// 引擎级 epoch 墙钟中断（`None` = 跟随 wasmtime 默认关闭；**注意内核看门狗
    /// 用 fuel**：开了也没人 `set_epoch_deadline`，不产生任何墙钟效果，构建期 warn）
    pub epoch_interruption: Option<bool>,
    /// 组件模型的 error-context 扩展（`None` = 跟随 wasmtime 默认）
    pub(crate) component_model_error_context: Option<bool>,
    /// Wasm 线程提案（`None` = 跟随 wasmtime 默认）
    pub(crate) wasm_threads: Option<bool>,
    /// Wasm SIMD 提案（`None` = 跟随 wasmtime 默认）
    pub(crate) wasm_simd: Option<bool>,
    /// Wasm bulk-memory 提案（`None` = 跟随 wasmtime 默认）
    pub(crate) wasm_bulk_memory: Option<bool>,
    /// Wasm 多线性内存提案（`None` = 跟随 wasmtime 默认）
    pub(crate) wasm_multi_memory: Option<bool>,
    /// Wasm tail-call 提案（`None` = 跟随 wasmtime 默认）
    pub(crate) wasm_tail_call: Option<bool>,
    /// Wasm 引用类型提案（`None` = 跟随 wasmtime 默认）
    pub(crate) wasm_reference_types: Option<bool>,
    /// Wasm 64 位线性内存提案（`None` = 跟随 wasmtime 默认）
    pub(crate) wasm_memory64: Option<bool>,
    /// 是否启用「信号式 trap」（`Config::signals_based_traps`；`None` = 跟随 wasmtime 默认开）
    ///
    /// `false` = 所有 wasm trap（`unreachable`/panic、边界检查、栈溢出、燃料耗尽……）
    /// 由生成代码经**显式 libcall** 抛出（内存访问附带显式边界检查），不依赖宿主信号
    /// 处理器；语义完全等价（错误仍带 wasm backtrace），代价是代码略大 / 内存访问略慢。
    ///
    /// **为什么需要这个开关（端宿主可配的端事实）**：Android 上 ART 会经 `libsigchain`
    /// 接管应用注册的信号处理器，wasmtime 的信号式 trap 在这条链上会被判成「非 wasm
    /// 故障」并把信号交回上一个处理器（WebView/crashpad）⇒ **任何 guest trap 都变成
    /// 宿主进程 SIGILL 退出**（2026-10-15 ai-chatbox 崩溃即此路径），而不是一条带
    /// backtrace 的插件错误。关掉信号式 trap 后 trap 由生成代码显式抛出，不再经过信号
    /// 链。移动宿主在当前值上取 `false`（见 `PluginManager` 的 `mobile_core_config`）；
    /// 桌面保持上游默认（信号式 trap 可用且更快）。
    ///
    /// 非看门狗项：不在 `reassert_locked_knobs` 锁定面内（逃生舱可覆盖），且关掉后
    /// 仍保留燃料/内存/栈全部上限（它只改 trap 的投递方式，不改限额）。
    pub signals_based_traps: Option<bool>,
}

impl Default for EngineTuning {
    fn default() -> Self {
        Self {
            // 显式钉死组：逐字等于 runtime.rs 构建 Engine 时的历史字面量
            component_model_async: true,
            backtrace_details: BacktraceDetails::default(),
            memory_may_move: false,
            // 跟随默认组：一律不调用 wasmtime API
            debug_info: None,
            native_unwind_info: None,
            parallel_compilation: None,
            opt_level: None,
            profiling: None,
            epoch_interruption: None,
            component_model_error_context: None,
            wasm_threads: None,
            wasm_simd: None,
            wasm_bulk_memory: None,
            wasm_multi_memory: None,
            wasm_tail_call: None,
            wasm_reference_types: None,
            wasm_memory64: None,
            signals_based_traps: None,
        }
    }
}

impl EngineTuning {
    /// 解析出实际要施加到 `wasmtime::Config` 的定制项（纯函数，可单测）
    ///
    /// 唯一推导规则（[`Self::debug_info`]）：**未显式配置且处于插件调试模式**
    /// 时按 `Some(true)` 处理——让既有注释（`runtime.rs` WASMTIME_BACKTRACE_DETAILS
    /// 段）与既有冒烟测试 `test_debug_mode_trap_includes_line_info` 的意图真正成立：
    /// wasmtime 默认 `debug_info = false` 不产 DWARF，只置环境变量拿不到 `file:line`。
    /// 显式配置永不被推导覆盖（含显式 `false`）。
    pub fn resolve(&self, plugin_debug_mode: bool) -> Self {
        let mut resolved = self.clone();
        if resolved.debug_info.is_none() && plugin_debug_mode {
            resolved.debug_info = Some(true);
        }
        resolved
    }
}

/// Store 资源上限（转发）：真源在 `wasmnest-host-kit`（lib-split 时搬迁）。
///
/// 为什么整型搬走、覆盖合并留在本模块：上限值对象是**机制**——ResourceLimiter 与
/// 燃料注入点直接消费它，且它随 `WasmPluginState` 一起住在机制内核里；而
/// 「把插件 manifest 的资源覆盖请求合并进来」是**配置面**，输入是插件 SDK 的
/// manifest 类型，机制内核不应认识。
pub use wasmnest_host_kit::limits::StoreLimits;

/// 应用插件 manifest 的资源覆盖请求：`None` 字段继承内核配置
///
/// 仅做「请求合并」+ **钳制到自身配置值**，不做跨上限仲裁——越界请求的最终
/// 钳制由安全模块负责（[`crate::security::SecurityFramework::resolve_store_limits`]），
/// 保证「谁声明谁合并、谁仲裁谁钳制」的职责边界。`max_wasm_stack_bytes`
/// 不在可请求面（Engine 构建期参数，见字段注释），恒继承配置。
///
/// **钳制到自身**：放宽请求（大于当前配置）被钳回配置值——历史上
/// 这里只做合并、钳制全交给 framework 记得调用，任何直接调用方都会拿到
/// 超限 StoreLimits（违背 `reservation >= max_memory`）。钳制到 base 后无论
/// 谁调用本函数，结果都不会突破当前配置。
///
/// **显式 `0` 视为无效覆盖**：请求值 0（如 `max_memory_bytes: 0`）
/// 不是合法资源限制（实例化期会得到不透明 wasmtime 错误），回落继承配置值
/// 并 warn 记录（防静默）；「收紧到 0」没有真实语义，不需要被支持。
///
/// 形态说明：本函数是原 `StoreLimits::apply_overrides` 固有方法的等价物，仅因
/// `StoreLimits` 已随机制内核搬出本模块（不能再给外来类型写 inherent impl）
/// 而降为自由函数。调用点：`security::framework::resolve_store_limits` 与本模块单测。
pub(crate) fn apply_store_overrides(
    base: &StoreLimits,
    request: &ResourceOverrides,
) -> StoreLimits {
    StoreLimits {
        fuel_per_call: nonzero_or_inherit(
            "fuel_per_call",
            request.fuel_per_call,
            base.fuel_per_call,
        ),
        // debug 放大倍率不在请求面（全局调试开关参数），恒继承配置
        fuel_debug_multiplier: base.fuel_debug_multiplier,
        max_memory_bytes: nonzero_or_inherit(
            "max_memory_bytes",
            request.max_memory_bytes,
            base.max_memory_bytes,
        ),
        max_table_entries: nonzero_or_inherit(
            "max_table_entries",
            request.max_table_entries,
            base.max_table_entries,
        ),
        max_wasm_stack_bytes: base.max_wasm_stack_bytes,
        max_instances: nonzero_or_inherit(
            "max_instances",
            request.max_instances,
            base.max_instances,
        ),
        max_memories: nonzero_or_inherit("max_memories", request.max_memories, base.max_memories),
        max_tables: nonzero_or_inherit("max_tables", request.max_tables, base.max_tables),
    }
}

/// 覆盖请求字段的取值助手：
/// - `Some(0)` 无效：回落继承并 warn（防实例化期不透明错误）；
/// - `Some(v)` 且 v > 当前配置：钳回当前配置（放宽请求不得突破当前配置，
///   直接调用方也拿不到超限值）；
/// - 其余取请求值；`None` 继承
fn nonzero_or_inherit<T>(field: &'static str, request: Option<T>, current: T) -> T
where
    T: Copy + PartialEq + PartialOrd + From<u8>,
{
    match request {
        Some(v) if v == T::from(0) => {
            tracing::warn!(
                field = %field,
                "Plugin resource override is 0 (not a valid limit), inheriting kernel config value"
            );
            current
        }
        Some(v) if v > current => {
            tracing::warn!(
                field = %field,
                "Plugin resource override exceeds kernel config, clamped to config value"
            );
            current
        }
        Some(v) => v,
        None => current,
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            consume_fuel: true,
            wasm_backtrace_max_frames: WASM_BACKTRACE_MAX_FRAMES,
            memory_reservation_bytes: defaults::MAX_PLUGIN_MEMORY_BYTES as u64,
            compile_cache: true,
            tuning: EngineTuning::default(),
        }
    }
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            engine: EngineConfig::default(),
            store: StoreLimits::default(),
            // 默认 mutex：验收通过前保持现状行为（回退窗口），
            call_model: CallModel::default(),
            // 默认全开：WASI 面是双端常态能力（用户裁决 2026-10-12），
            // 关它是运维/宿主显式动作，不是缺省
            wasi: WasiConfig::default(),
        }
    }
}

impl CoreConfig {
    /// 默认配置文件名（应用配置目录下）
    pub const FILE_NAME: &'static str = "wasm-core.json";

    /// 生产启动路径的「读配置或回落默认」
    ///
    /// 文件缺失 → 编译期默认；文件非法（解析/校验失败）→ **warn 记录 + 回落默认**，
    /// 不阻断启动（配置是可选覆盖面）。非法配置必须留痕：静默回落到默认会把
    /// 「明明配了却不生效」变成无迹可查的幽灵问题。
    ///
    /// 两端宿主与 `WasmRuntime::new` 共用此入口——宿主若要叠加端固定项
    /// （如移动端关信号式 trap），先取本函数再改写字段，保证「配置文件覆盖面」
    /// 不被绕过。
    pub fn load_or_default(path: &Path) -> Self {
        match Self::load_from(path) {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "内核配置加载失败，回落编译期默认");
                Self::default()
            }
        }
    }

    /// 从 JSON 文件加载配置；文件不存在返回默认配置
    ///
    /// 解析失败/校验失败返回带操作上下文的错误（调用方决定降级策略——
    /// 生产启动路径记录 warn 并回落默认，见 `WasmRuntime::new`）
    pub(crate) fn load_from(path: &Path) -> crate::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path).map_err(|e| {
            crate::AppError::Config(format!("读取内核配置文件 '{}' 失败: {}", path.display(), e))
        })?;
        let cfg: Self = serde_json::from_str(&text).map_err(|e| {
            crate::AppError::Config(format!("解析内核配置文件 '{}' 失败: {}", path.display(), e))
        })?;
        cfg.validate().map_err(|e| {
            crate::AppError::Config(format!("内核配置文件 '{}' 非法: {}", path.display(), e))
        })?;
        Ok(cfg)
    }

    /// 合法性校验（跨字段约束一并在此）
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.store.fuel_per_call == 0 {
            return Err(
                "store.fuel_per_call 必须 > 0（为 0 会让任何插件调用立即 trap）".to_string(),
            );
        }
        if self.store.fuel_debug_multiplier == 0 {
            return Err("store.fuel_debug_multiplier 必须 > 0".to_string());
        }
        // fuel × 倍率的乘积必须不溢出——debug 模式下 `fuel_budget_for`
        // 会饱和，但配置面不该把「超产品预算」放进来（加载期就拒掉）
        if self
            .store
            .fuel_per_call
            .checked_mul(self.store.fuel_debug_multiplier)
            .is_none()
        {
            return Err(
                "store.fuel_per_call × fuel_debug_multiplier 溢出 u64（debug 模式预算无法表示）"
                    .to_string(),
            );
        }
        if self.store.max_memory_bytes == 0 {
            return Err("store.max_memory_bytes 必须 > 0".to_string());
        }
        // 兄弟字段同样显式拒绝零值（坏配置不该拖到 Engine/Store 构造期
        // 才报不透明错误）
        if self.store.max_table_entries == 0 {
            return Err("store.max_table_entries 必须 > 0".to_string());
        }
        if self.store.max_wasm_stack_bytes == 0 {
            return Err(
                "store.max_wasm_stack_bytes 必须 > 0（0 会让任意深度的 wasm 递归立即栈溢出）"
                    .to_string(),
            );
        }
        if self.store.max_instances == 0
            || self.store.max_memories == 0
            || self.store.max_tables == 0
        {
            return Err(
                "store.max_instances/max_memories/max_tables 必须 > 0（为 0 组件无法实例化）"
                    .to_string(),
            );
        }
        if self.engine.wasm_backtrace_max_frames == 0 {
            return Err("engine.wasm_backtrace_max_frames 必须 > 0".to_string());
        }
        // 插件基线是 wasip3 + 组件模型异步（wasmtime-wasi p3），关掉会让
        // 随包插件全部实例化失败——灰度开关写错不得静默生效
        if !self.engine.tuning.component_model_async {
            return Err(
                "engine.tuning.component_model_async 必须为 true（WasmNest 插件基线为 wasip3 + 组件模型异步；\
                 关掉会让随包插件全部实例化失败）"
                    .to_string(),
            );
        }
        if self.engine.memory_reservation_bytes < self.store.max_memory_bytes as u64 {
            return Err(format!(
                "engine.memory_reservation_bytes（{}）必须 >= store.max_memory_bytes（{}）——\
                 预留小于上限会让合法内存增长退化为搬移/失败路径",
                self.engine.memory_reservation_bytes, self.store.max_memory_bytes
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/config/tests.rs"]
mod tests;
