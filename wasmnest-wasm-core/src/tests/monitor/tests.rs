//! 单元测试面（从 `monitor.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`monitor::tests`），私有项可见性不变。
use super::*;

#[test]
fn registry_get_or_create_is_idempotent_per_plugin() {
    let reg = MetricsRegistry::new();
    let a1 = reg.plugin("com.wasmnest.a");
    let a2 = reg.plugin("com.wasmnest.a");
    let b = reg.plugin("com.wasmnest.b");
    assert!(Arc::ptr_eq(&a1, &a2), "同插件必须返回同一句柄");
    assert!(!Arc::ptr_eq(&a1, &b));
}

/// 卸载清理：移除后快照不再包含该插件，其他插件不受影响；重装从零开始
#[test]
fn remove_plugin_drops_only_its_snapshot_entry() {
    let reg = MetricsRegistry::new();
    reg.plugin("com.wasmnest.a")
        .record_lifecycle(LifecycleEvent::Instantiate);
    reg.plugin("com.wasmnest.b")
        .record_lifecycle(LifecycleEvent::Instantiate);

    assert!(reg.remove("com.wasmnest.a"));
    let snap = reg.snapshot();
    assert!(
        snap["plugins"].get("com.wasmnest.a").is_none(),
        "卸载后旧指标不得继续出现在快照里: {snap}"
    );
    assert_eq!(
        snap["plugins"]["com.wasmnest.b"]["lifecycle"]["instantiate"],
        1
    );

    assert!(!reg.remove("com.wasmnest.a"), "重复移除是无害 no-op");
    assert_eq!(
        reg.plugin("com.wasmnest.a").snapshot().lifecycle["instantiate"],
        0,
        "重装同 id 必须从零计数，不继承卸载前指标"
    );
}

#[test]
fn plugin_meta_is_exposed_and_cleared_on_remove() {
    let reg = MetricsRegistry::new();
    reg.plugin("com.wasmnest.monitor");
    reg.set_plugin_meta(
        "com.wasmnest.monitor",
        serde_json::json!({ "name": "Monitor", "kind": "internal-business" }),
    );
    let snap = reg.snapshot();
    assert_eq!(
        snap["plugin_meta"]["com.wasmnest.monitor"]["kind"],
        "internal-business"
    );

    reg.remove("com.wasmnest.monitor");
    let snap = reg.snapshot();
    assert!(
        snap.get("plugin_meta").is_none(),
        "卸载后元数据不得以幽灵条目残留: {snap}"
    );
}

#[test]
fn memory_growth_tracks_current_and_peak() {
    let m = PluginMetrics::default();
    m.record_memory_growth(1024);
    m.record_memory_growth(4096);
    m.record_memory_growth(2048); // 回落不动峰值
    let snap = m.snapshot();
    assert_eq!(snap.memory_current_bytes, 2048);
    assert_eq!(snap.memory_peak_bytes, 4096);
}

#[test]
fn call_aggregation_counts_fuel_and_duration() {
    let m = Arc::new(PluginMetrics::default());
    for _ in 0..3 {
        let _t = m.start_call();
        m.record_fuel_consumed(100);
    } // 3 次调用在此落账（drop 计时）
    m.record_fuel_consumed(50);
    let snap = m.snapshot();
    assert_eq!(snap.calls_total, 3);
    assert_eq!(snap.fuel_consumed_total, 350);
    assert_eq!(
        snap.call_duration_buckets.iter().sum::<u64>(),
        3,
        "直方图桶计数必须等于调用数"
    );
}

#[test]
fn duration_histogram_bucket_boundaries() {
    let m = PluginMetrics::default();
    m.record_call_duration(500); // < 1ms → 桶 0
    m.record_call_duration(1_000); // ≥ 1ms → 桶 1
    m.record_call_duration(20_000_000); // ≥ 10s → 最后桶
    let snap = m.snapshot();
    assert_eq!(snap.call_duration_buckets[0], 1);
    assert_eq!(snap.call_duration_buckets[1], 1);
    assert_eq!(snap.call_duration_buckets[5], 1);
    assert_eq!(snap.call_duration_us_max, 20_000_000);
}

/// 授权决策计数：三类决策分别落到 authz.allow / deny / require_approval，
/// 累加正确且互不串位（core-security 管线的唯一埋点入口）
#[test]
fn authz_decisions_counted_by_kind() {
    let m = PluginMetrics::default();
    m.record_authz_decision(AuthzDecisionKind::Allow);
    m.record_authz_decision(AuthzDecisionKind::Allow);
    m.record_authz_decision(AuthzDecisionKind::Deny);
    m.record_authz_decision(AuthzDecisionKind::RequireApproval);
    m.record_authz_decision(AuthzDecisionKind::RequireApproval);
    m.record_authz_decision(AuthzDecisionKind::RequireApproval);
    let snap = m.snapshot();
    assert_eq!(snap.authz["allow"], 2);
    assert_eq!(
        snap.authz["deny"], 1,
        "deny 不得记入 allow/require_approval 桶"
    );
    assert_eq!(snap.authz["require_approval"], 3);
}

/// 授权记录容量丢弃计数与决策计数互不串台
///
/// 变异判据：把 `record_authz_record_dropped` 记到 `authz` 段的某个槽位，
/// 本条的 allow 计数或 dropped 计数必有一侧转红。
#[test]
fn authz_record_drops_counted_separately_from_decisions() {
    let m = PluginMetrics::default();
    m.record_authz_decision(AuthzDecisionKind::Allow);
    m.record_authz_record_dropped();
    m.record_authz_record_dropped();
    let snap = m.snapshot();
    assert_eq!(snap.authz["records_dropped"], 2, "丢弃必须有自己的桶");
    assert_eq!(snap.authz["allow"], 1, "丢弃不得计入放行决策");
    assert_eq!(snap.authz["deny"], 0);
    assert_eq!(snap.authz["require_approval"], 0);
}

/// 总线计数：队列满丢弃与格式不匹配拒绝分别累计，互不影响
/// （背压/格式过滤的监控落点）
#[test]
fn bus_dropped_and_format_rejected_counted_separately() {
    let m = PluginMetrics::default();
    m.record_bus_dropped();
    m.record_bus_dropped();
    m.record_bus_format_rejected();
    let snap = m.snapshot();
    assert_eq!(snap.bus["dropped"], 2);
    assert_eq!(snap.bus["format_rejected"], 1, "格式拒绝不得计入 dropped");
}

#[test]
fn lifecycle_counts_and_last_timestamp() {
    let m = PluginMetrics::default();
    m.record_lifecycle(LifecycleEvent::Instantiate);
    m.record_lifecycle(LifecycleEvent::ActivateOk);
    m.record_lifecycle(LifecycleEvent::Trap);
    m.record_lifecycle(LifecycleEvent::Trap);
    let snap = m.snapshot();
    assert_eq!(snap.lifecycle["instantiate"], 1);
    assert_eq!(snap.lifecycle["activate_ok"], 1);
    assert_eq!(snap.lifecycle["trap"], 2);
    assert_eq!(snap.lifecycle["deactivate"], 0);
    assert!(
        snap.lifecycle_last_unix.contains_key("trap"),
        "发生过的事件须有最近时间戳"
    );
    assert!(
        !snap.lifecycle_last_unix.contains_key("deactivate"),
        "未发生的事件不出现时间戳"
    );
}

#[test]
fn snapshot_shape_is_stable_json_with_plugin_dimension() {
    let reg = MetricsRegistry::new();
    reg.plugin("com.wasmnest.a")
        .record_lifecycle(LifecycleEvent::Instantiate);
    let snap = reg.snapshot();
    let plugin = &snap["plugins"]["com.wasmnest.a"];
    assert!(plugin.is_object(), "快照必须按 plugin_id 维度组织: {snap}");
    for key in [
        "memory_current_bytes",
        "memory_peak_bytes",
        "calls_total",
        "calls_in_flight",
        "fuel_consumed_total",
        "call_duration_us_total",
        "call_duration_us_max",
        "call_duration_buckets",
        "lifecycle",
        "lifecycle_last_unix",
        "trap_reasons",
        "memory_grow_denied_total",
        "table_grow_denied_total",
        "activation_us_total",
        "activation_us_max",
        "quota",
        "authz",
        "bus",
    ] {
        assert!(plugin.get(key).is_some(), "快照缺字段 {key}");
    }
    assert_eq!(plugin["lifecycle"]["instantiate"], 1);
}

/// 全量快照顶层结构逐字节对照（行为零变化锁）：
/// `{"plugins":…,"task":…}` 两段与字段形状与旧内联实现一致
/// （serde_json Map 无 preserve_order，键字母序 plugins < task）。
/// task 段枚举字段沿用 host-task 既有 camelCase 键名。
#[test]
fn snapshot_byte_shape_matches_legacy_plugins_plus_task_layout() {
    struct FixedTask;
    impl MetricsSource for FixedTask {
        fn snapshot(&self) -> serde_json::Value {
            serde_json::json!({
                "jobsSubmittedTotal": 0,
                "jobsRejectedTotal": 0,
                "unitsCompletedTotal": 0,
                "concurrentUnitsPeak": 0,
                "eventsDroppedTotal": 0,
            })
        }
    }
    let reg = MetricsRegistry::new();
    reg.register_source("task", Box::new(FixedTask));
    assert_eq!(
        reg.snapshot().to_string(),
        r#"{"plugins":{},"task":{"concurrentUnitsPeak":0,"eventsDroppedTotal":0,"jobsRejectedTotal":0,"jobsSubmittedTotal":0,"unitsCompletedTotal":0}}"#
    );
}

/// 系统维度快照源并入全量快照：plugins 段与 task 段并存互不影响
#[test]
fn snapshot_merges_registered_system_sources() {
    struct FakeTask;
    impl MetricsSource for FakeTask {
        fn snapshot(&self) -> serde_json::Value {
            serde_json::json!({"jobsSubmittedTotal": 7})
        }
    }
    let reg = MetricsRegistry::new();
    reg.plugin("com.wasmnest.a")
        .record_lifecycle(LifecycleEvent::Instantiate);
    reg.register_source("task", Box::new(FakeTask));
    let snap = reg.snapshot();
    assert_eq!(
        snap["plugins"]["com.wasmnest.a"]["lifecycle"]["instantiate"],
        1
    );
    assert_eq!(snap["task"]["jobsSubmittedTotal"], 7);
}

/// 注册点幂等：同名重复注册覆盖不叠加（重注册后快照只反映新源）
#[test]
fn register_source_overwrites_on_duplicate_name() {
    struct SourceV1;
    impl MetricsSource for SourceV1 {
        fn snapshot(&self) -> serde_json::Value {
            serde_json::json!({"v": 1})
        }
    }
    struct SourceV2;
    impl MetricsSource for SourceV2 {
        fn snapshot(&self) -> serde_json::Value {
            serde_json::json!({"v": 2})
        }
    }
    let reg = MetricsRegistry::new();
    reg.register_source("task", Box::new(SourceV1));
    reg.register_source("task", Box::new(SourceV2));
    assert_eq!(reg.snapshot()["task"]["v"], 2, "重复注册必须覆盖，不得叠加");
}

/// 未注册段确定性降级：快照不 panic、该段缺失（fail-visible）。
/// 生产路径 runtime 初始化即注册 task 源，无此窗口；仅裸 registry
/// 单测路径可观测。
#[test]
fn unregistered_source_segment_absent_without_panic() {
    let reg = MetricsRegistry::new();
    let snap = reg.snapshot();
    assert!(snap.get("plugins").is_some());
    assert!(snap.get("task").is_none(), "未注册段缺失而非 panic");
}

// `plugins` 是快照保留段名，用户源不得占用——保留名注册被拒绝，
/// 插件维度段不被静默覆盖/碰撞。变异判据：register_source 放行保留名 ⇒ 转红。
#[test]
fn reserved_plugins_segment_name_rejected_for_user_sources() {
    struct Sneaky;
    impl MetricsSource for Sneaky {
        fn snapshot(&self) -> serde_json::Value {
            serde_json::json!({ "hijacked": true })
        }
    }
    let reg = MetricsRegistry::new();
    reg.register_source("plugins", Box::new(Sneaky));
    let snap = reg.snapshot();
    assert!(
        !snap["plugins"].get("hijacked").is_some(),
        "保留段不得被用户源劫持: {snap}"
    );
    // 正常段名仍可注册
    reg.register_source("custom", Box::new(Sneaky));
    assert!(reg.snapshot()["custom"]["hijacked"].as_bool().is_some());
}

// 用户 `MetricsSource::snapshot()` 回捣注册表（取插件句柄 → 写锁）
/// 不得死锁——快照先释放两把读锁再调用户回调。
#[test]
fn user_source_reentry_into_registry_does_not_deadlock() {
    struct Reentrant {
        reg: std::sync::Arc<MetricsRegistry>,
    }
    impl MetricsSource for Reentrant {
        fn snapshot(&self) -> serde_json::Value {
            // 回捣：取插件句柄并记账（需要写锁路径）——持读锁期间调用即死锁
            self.reg
                .plugin("com.wasmnest.reentrant")
                .record_memory_growth(8);
            serde_json::json!({ "ok": true })
        }
    }
    let reg = std::sync::Arc::new(MetricsRegistry::new());
    reg.register_source("reentrant", Box::new(Reentrant { reg: reg.clone() }));
    // 快照正常返回（修复前：持读锁调源回调 → 回调请求写锁 → 自锁）
    let snap = reg.snapshot();
    assert_eq!(snap["reentrant"]["ok"], serde_json::json!(true));
    // 回调的记账确实落盘（回调发生在 plugins 段构建之后，故第二次快照才可见）
    assert_eq!(
        reg.plugin("com.wasmnest.reentrant")
            .snapshot()
            .memory_current_bytes,
        8
    );
    assert_eq!(
        reg.snapshot()["plugins"]["com.wasmnest.reentrant"]["memory_current_bytes"],
        8,
        "回捣记账应进入插件维度段"
    );
}

// current 与 peak 同序观察自洽——回落分配后读到的 current 不大于 peak
#[test]
fn memory_current_never_exceeds_peak_in_snapshot() {
    let m = PluginMetrics::default();
    m.record_memory_growth(4096);
    m.record_memory_growth(1024); // 回落
    let snap = m.snapshot();
    assert!(snap.memory_current_bytes <= snap.memory_peak_bytes);
    assert_eq!(snap.memory_peak_bytes, 4096);
}
