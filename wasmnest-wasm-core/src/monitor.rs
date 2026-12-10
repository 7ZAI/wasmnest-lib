//! 监控模块（core-monitor）
//!
//! 内核运行时指标埋点与观测：
//! - 每插件 Store 线性内存当前值/峰值（记账挂在 ResourceLimiter 增长回调）
//! - 导出调用聚合：次数 / 燃料消耗总量 / 耗时分布（直方图桶）
//! - 插件生命周期事件计数（实例化/激活成功/激活失败/停用/trap/降级）+ 最近发生时间
//! - 快照导出：一次调用拿全量 JSON（前端诊断页、CLI、未来 sink 扩展的统一数据源）
//!
//! 红线：热路径埋点为纯原子操作，零日志（热路径不产生日志开销）；
//! 指标标签只用 `plugin_id` 等结构化维度，禁止拼消息字符串。
//!
//! 可扩展性：所有写入收敛于 [`MetricsRegistry::plugin`] 返回的 [`PluginMetrics`]
//! 句柄，未来新增指标只需在 [`PluginMetrics`] 加字段；系统维度段经
//! [`MetricsRegistry::register_source`] 注册 [`MetricsSource`] 自供给（如 host-task
//! 的 `task` 段），monitor 不内联依赖兄弟模块；sink 扩展点（文件/远程上报）以
//! 消费 [`MetricsRegistry::snapshot`] 的方式接入，不改埋点侧。

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

// ==================== 迁往机制内核的类型（转发） ====================
//
// `wasmnest-host-kit` 持有本模块的**值对象层**（单插件原子计数器 + 生命周期/授权
// 维度枚举 + 计时器 + 快照形状），本模块只留**注册表与诊断面**（`MetricsRegistry` /
// `MetricsSource` / JSON 拼装）。拆的理由：值对象是 `WasmPluginState` 的字段类型，
// 机制内核不依赖宿主，就必须能命名它们（能力域脱绑，见 2026-10-07 拆分系）。
//
// 可见性以 `pub use` 原样转发，既有 `monitor::PluginMetrics` 等引用路径逐字不变。
pub use wasmnest_host_kit::metrics::{
    AuthzDecisionKind, CallTimer, LifecycleEvent, PluginMetrics, PluginMetricsSnapshot, TrapKind,
};

// ==================== 快照出口端口（WIT `host-metrics` 的宿主侧句柄） ====================

/// 指标快照源（宿主装配面注入；内核不反向依赖宿主持有方式）
///
/// 由 `WasmRuntime` 在装配期把 [`MetricsRegistry`] 写进 `WasmHostContext` 的槽位，
/// WIT `host-metrics.snapshot` 只经本 trait 取字符串——内核绑定层不认识「谁持有
/// 注册表」，移动 / 桌面 / 无头三种装配同一条路径。
///
/// 未装配时返回 `Err`（fail-visible）：不返回 `{}` 冒充「没有插件」，
/// 否则监控应用会把断链显示成「一切正常」。
pub trait MetricsSnapshotSource: Send + Sync {
    /// 全量快照 JSON（形状同 [`MetricsRegistry::snapshot`]）
    fn snapshot_json(&self) -> Result<String, String>;
}

impl MetricsSnapshotSource for MetricsRegistry {
    fn snapshot_json(&self) -> Result<String, String> {
        serde_json::to_string(&self.snapshot())
            .map_err(|e| format!("metrics snapshot serialization failed: {e}"))
    }
}

// ==================== 系统维度快照源（注册制） ====================

/// 系统维度指标快照源（去环：Observer + Registry 模式）
///
/// monitor 不主动 import 兄弟模块——各维度数据属主（如 host-task 的 `task` 段）
/// 实现本 trait，并在 runtime 初始化时经 [`MetricsRegistry::register_source`]
/// 自注册；全量快照通过 trait 对象回调合并输出。注册名即快照输出段名，
/// 重复注册覆盖不叠加（注册点幂等）。
pub trait MetricsSource: Send + Sync {
    /// 本维度快照（JSON；键名 camelCase，沿既有 JSON 惯例由属主自定）
    fn snapshot(&self) -> serde_json::Value;
}

// ==================== 指标注册表 ====================

/// 指标注册表（内核级共享，线程安全）
///
/// 经 [`crate::runtime::WasmRuntime::monitor`] 获取；
/// 所有埋点方（limiter / 导出调用 / 生命周期）先取插件句柄再记账
pub struct MetricsRegistry {
    /// plugin_id → 指标集
    plugins: RwLock<HashMap<String, Arc<PluginMetrics>>>,
    /// 系统维度快照源（键 = 快照输出段名，如 `task`；注册制注入，见 [`MetricsSource`]）
    sources: RwLock<HashMap<String, Arc<dyn MetricsSource>>>,
    /// 插件元数据（name / kind / state 等只读展示字段；宿主在装载 / 状态变更时写入）。
    /// 与指标分开：指标是热路径原子计数，元数据是低频结构化事实，不参与记账。
    plugin_meta: RwLock<HashMap<String, serde_json::Value>>,
}

/// 锁中毒恢复：记录事件后继续（指标是对外观测面，锁中毒不应让整个监控面
/// 永久 panic；恢复的代价是可能丢一笔计数，比全入口崩溃可接受）
fn recovered<T>(e: std::sync::PoisonError<T>, what: &'static str) -> T {
    tracing::warn!(what, "MetricsRegistry lock poisoned, recovering");
    e.into_inner()
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            plugins: RwLock::new(HashMap::new()),
            sources: RwLock::new(HashMap::new()),
            plugin_meta: RwLock::new(HashMap::new()),
        }
    }

    /// 注册系统维度快照源（幂等：同名重复注册覆盖不叠加）
    ///
    /// `plugins` 是快照的**保留段名**（插件维度指标），用户源不得占用——
    /// 否则注册名 `"plugins"` 的源会静默覆盖/碰撞插件维度段。
    /// 保留名注册被拒绝（error 日志 + 跳过注册）：快照里该段缺失本身就是
    /// fail-visible 信号。
    pub fn register_source(&self, name: &str, source: Box<dyn MetricsSource>) {
        if name == "plugins" {
            tracing::error!(
                name = %name,
                "MetricsRegistry: 快照段名 'plugins' 是插件维度保留段，拒绝注册（R-18）"
            );
            return;
        }
        self.sources
            .write()
            .unwrap_or_else(|e| recovered(e, "sources"))
            .insert(name.to_string(), Arc::from(source));
    }

    /// 获取（或创建）插件指标句柄
    pub fn plugin(&self, plugin_id: &str) -> Arc<PluginMetrics> {
        // 快路径：读锁命中
        if let Some(m) = self
            .plugins
            .read()
            .unwrap_or_else(|e| recovered(e, "plugins"))
            .get(plugin_id)
        {
            return m.clone();
        }
        let mut map = self
            .plugins
            .write()
            .unwrap_or_else(|e| recovered(e, "plugins"));
        map.entry(plugin_id.to_string())
            .or_insert_with(|| Arc::new(PluginMetrics::default()))
            .clone()
    }

    /// 移除插件指标句柄（卸载路径调用）
    ///
    /// 注册表必须与「已加载插件集合」一致：卸载后残留的旧计数会以状态未知的
    /// 幽灵卡形式出现在监控快照里，直到宿主重启。重装 / 停机重载**不**走这里
    /// ——它们的累计计数应延续，只有卸载意味着插件生命周期真正结束。
    ///
    /// 返回是否命中；已取出的 `Arc<PluginMetrics>` 句柄仍可记账，但不再进入快照。
    pub fn remove(&self, plugin_id: &str) -> bool {
        let removed = self
            .plugins
            .write()
            .unwrap_or_else(|e| recovered(e, "plugins"))
            .remove(plugin_id)
            .is_some();
        self.plugin_meta
            .write()
            .unwrap_or_else(|e| recovered(e, "plugin_meta"))
            .remove(plugin_id);
        removed
    }

    /// 写入 / 覆盖插件元数据（name / kind / state 等只读展示字段）。
    ///
    /// 宿主在装载、激活状态变更时调用；不属于指标热路径。快照中以
    /// `plugin_meta.<plugin_id>` 输出，移动端 monitor 用它做服务 / 应用分类，
    /// 避免为分类新增 WIT 原语或要求目标插件参与。
    pub fn set_plugin_meta(&self, plugin_id: &str, meta: serde_json::Value) {
        self.plugin_meta
            .write()
            .unwrap_or_else(|e| recovered(e, "plugin_meta"))
            .insert(plugin_id.to_string(), meta);
    }

    /// 全量快照（JSON）：`{ "plugins": { "<plugin_id>": { ... } }, <source_name>: { ... }, ... }`
    ///
    /// `plugins` 段为插件维度指标；其余段来自已注册的 [`MetricsSource`]。
    /// host-task 的 `task` 段由 `exec::task` 经 [`Self::register_source`] 注册，
    /// 内容见 [`crate::exec::task::task_metrics_snapshot`]：任务提交/拒绝
    /// 计数、单元完成累计、并发高水位、回调丢弃计数——各段均纯原子
    /// 记账、快照导出是唯一消费口。未注册段在快照中缺失而非 panic（确定性降级，
    /// fail-visible；生产路径 runtime 初始化即注册，无此窗口）。
    ///
    /// **用户回调不持锁**：`MetricsSource::snapshot()` 是任意实现（可能回捣
    /// 注册表取插件句柄 → 写锁请求）；在短锁内先收集源列表、释放两把读锁后再逐个
    /// 调用，杜绝「快照持读锁 → 源回调请求写锁 → 自锁/饥饿」。
    pub fn snapshot(&self) -> serde_json::Value {
        let plugins: serde_json::Map<String, serde_json::Value> = {
            let map = self
                .plugins
                .read()
                .unwrap_or_else(|e| recovered(e, "plugins"));
            map.iter()
                .map(|(id, m)| {
                    (
                        id.clone(),
                        serde_json::to_value(m.snapshot()).unwrap_or(serde_json::Value::Null),
                    )
                })
                .collect()
        };
        let mut out = serde_json::Map::new();
        out.insert("plugins".to_string(), serde_json::Value::Object(plugins));
        // 插件元数据段（可选；没有写入时保持旧快照形状，旧消费方零迁移）
        let meta: serde_json::Map<String, serde_json::Value> = {
            let map = self
                .plugin_meta
                .read()
                .unwrap_or_else(|e| recovered(e, "plugin_meta"));
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        if !meta.is_empty() {
            out.insert("plugin_meta".to_string(), serde_json::Value::Object(meta));
        }
        // 短锁收集源（Arc 克隆），锁外调用用户回调
        let sources: Vec<(String, Arc<dyn MetricsSource>)> = {
            let s = self
                .sources
                .read()
                .unwrap_or_else(|e| recovered(e, "sources"));
            s.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        for (name, source) in sources {
            out.insert(name, source.snapshot());
        }
        serde_json::Value::Object(out)
    }
}

#[cfg(test)]
#[path = "tests/monitor/tests.rs"]
mod tests;
