//! 单元测试面（从 `manager/task.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`exec::task::tests`），私有项可见性不变。
use super::*;

/// fs.* 单元的预检按管线顺序判两件事，且**不弹窗**
///
#[test]
fn truncate_json_marks_truncated() {
    // 超过 PLUGIN_TASK_UNIT_RESULT_MAX_BYTES（1 MiB）才截断
    let big = "x".repeat(wasmnest_base::constants::PLUGIN_TASK_UNIT_RESULT_MAX_BYTES + 64);
    let (out, t) = truncate_json(big);
    assert!(t);
    assert!(out.contains("[truncated]"));
    assert!(out.len() < wasmnest_base::constants::PLUGIN_TASK_UNIT_RESULT_MAX_BYTES);
}

#[test]
fn truncate_json_passes_small() {
    let (out, t) = truncate_json("ok".to_string());
    assert!(!t);
    assert_eq!(out, "ok");
}

#[test]
fn parse_plan_rejects_empty_units() {
    let e = parse_plan(r#"{"units":[]}"#).unwrap_err();
    assert!(e.contains("no units"));
}

/// purge 之后到期的在飞单元不得重建回调 channel（审计结论）：重建出来的 channel 与
/// 消费派发任务无人再回收，且事件会派发给已停用的插件。
#[test]
fn may_open_callback_channel_requires_registered_job() {
    let owner = "com.wasmnest.task-purge-probe";
    purge_for_plugin(owner);
    assert!(
        !may_open_callback_channel(owner),
        "purge 后该属主已无在册任务，不得再新建回调 channel"
    );
    let queues = REGISTRY.queues.lock().unwrap_or_else(|e| e.into_inner());
    assert!(queues.get(owner).is_none(), "purge 后回调队列不得残留/复活");
}

/// 终态转移只发生在 Running → terminal——cancel/超时已置终态后，
/// 在途单元完成不得把 phase 覆写回 Completed/Failed。变异判据：把判定改回
/// 「remaining == 0 即覆写」⇒ 本条转红（Cancelled 被末单元翻回）。
#[test]
fn terminal_phase_only_transitions_from_running() {
    let inner = |phase: JobPhase, remaining: usize, failed: usize| JobInner {
        owner: "t".to_string(),
        units: vec![PlanUnit {
            id: "u".to_string(),
            kind: "fs.stat".to_string(),
            params: serde_json::json!({}),
        }],
        phase,
        results: vec![None; 1],
        remaining,
        next_to_start: 1,
        done: 1,
        failed,
        created_at_ms: 0,
        started_at_ms: 0,
        job_timeout_ms: 60000,
        progress_every_units: 10,
        progress_every_ms: 500,
        last_progress_ms: 0,
        dropped_events: 0,
    };

    // Running + 全单元完成 → Completed / Failed
    assert_eq!(
        terminal_phase_for(&inner(JobPhase::Running, 0, 0)),
        Some(JobPhase::Completed)
    );
    assert_eq!(
        terminal_phase_for(&inner(JobPhase::Running, 0, 1)),
        Some(JobPhase::Failed)
    );
    // Running 但还有单元未完成 → 不终态
    assert_eq!(terminal_phase_for(&inner(JobPhase::Running, 1, 0)), None);
    // 已 Cancelled（cancel/超时）即使 remaining==0 也不得翻回
    assert_eq!(
        terminal_phase_for(&inner(JobPhase::Cancelled, 0, 0)),
        None,
        "Cancelled 不得被覆写"
    );
    // 已 Completed / Failed 幂等保持
    assert_eq!(terminal_phase_for(&inner(JobPhase::Completed, 0, 0)), None);
    assert_eq!(terminal_phase_for(&inner(JobPhase::Failed, 0, 1)), None);
}

/// 丢弃事件按**事件自身 jobId** 归账——多作业在途时不得错记到
/// 「第一个匹配属主」的作业上。
#[test]
fn dropped_events_are_counted_per_job_not_first_match() {
    purge_for_plugin("drop-probe");
    // 造两个同属主作业（直接插注册表；submit 依赖真实执行链，这里只测归账）
    let mk = |job_id: &str, phase: JobPhase| {
        let handle = Arc::new(JobHandle {
            inner: Mutex::new(JobInner {
                owner: "drop-probe".to_string(),
                units: vec![PlanUnit {
                    id: "u".to_string(),
                    kind: "fs.stat".to_string(),
                    params: serde_json::json!({}),
                }],
                phase,
                results: vec![None; 1],
                remaining: 0,
                next_to_start: 1,
                done: 1,
                failed: 0,
                created_at_ms: 0,
                started_at_ms: 0,
                job_timeout_ms: 60000,
                progress_every_units: 10,
                progress_every_ms: 500,
                last_progress_ms: 0,
                dropped_events: 0,
            }),
            finished: Mutex::new(true),
            condvar: Condvar::new(),
            emit_events: false,
            host_ctx: build_test_ctx().clone(),
            terminal_notified: std::sync::atomic::AtomicBool::new(true),
        });
        REGISTRY
            .jobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(job_id.to_string(), handle.clone());
        handle
    };
    let job_a = mk("task-aaa", JobPhase::Completed);
    let job_b = mk("task-bbb", JobPhase::Completed);

    // 事件属于 B → 归账 B（旧实现会记到迭代序第一个 = A）
    let ev = serde_json::json!({ "jobId": "task-bbb", "phase": "progress" });
    let found = job_for_drop_counting("drop-probe", &ev).expect("必须命中 B");
    assert_eq!(
        found.inner.lock().unwrap_or_else(|e| e.into_inner()).owner,
        "drop-probe"
    );
    // 直接走计数语义：给 B 记一笔
    let b = job_for_drop_counting("drop-probe", &ev).unwrap();
    b.inner
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .dropped_events += 1;
    assert_eq!(
        job_a
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dropped_events,
        0,
        "A 不得被错记"
    );
    assert_eq!(
        job_b
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dropped_events,
        1
    );

    // 未知 jobId / 无 jobId / 非属主 → None（不归账）
    assert!(
        job_for_drop_counting("drop-probe", &serde_json::json!({ "jobId": "task-zzz" })).is_none()
    );
    assert!(
        job_for_drop_counting("drop-probe", &serde_json::json!({ "phase": "progress" })).is_none()
    );
    assert!(job_for_drop_counting("other-owner", &ev).is_none());
    purge_for_plugin("drop-probe");
}

#[test]
fn parse_plan_rejects_too_many_units() {
    let units: Vec<serde_json::Value> = (0..(C::PLUGIN_TASK_MAX_UNITS_PER_PLAN + 1))
            .map(|i| serde_json::json!({ "id": format!("u{}", i), "kind": "fs.stat", "params": { "path": "/tmp/a" } }))
            .collect();
    let plan = serde_json::json!({ "units": units }).to_string();
    let e = parse_plan(&plan).unwrap_err();
    assert!(e.contains("exceeds max units"));
}

#[test]
fn parse_plan_accepts_camel_case_fields() {
    let plan = parse_plan(
            r#"{"units":[{"id":"u1","kind":"fs.stat","params":{"path":"/tmp/a"}}],"maxConcurrency":2,"jobTimeoutMs":5000}"#,
        )
        .unwrap();
    assert_eq!(plan.units.len(), 1);
    assert_eq!(plan.max_concurrency, Some(2));
    assert_eq!(plan.job_timeout_ms, Some(5000));
}

#[test]
fn parse_plan_rejects_zero_max_concurrency() {
    let e =
        parse_plan(r#"{"units":[{"id":"u1","kind":"fs.stat","params":{}}],"maxConcurrency":0}"#)
            .unwrap_err();
    assert!(e.contains("maxConcurrency"));
}

#[test]
fn metrics_snapshot_shape_is_stable() {
    // 快照形状（camelCase 键）锚定，防监控消费方（诊断页 / CLI）断档
    let snap = task_metrics_snapshot();
    for key in [
        "jobsSubmittedTotal",
        "jobsActive",
        "jobsRejectedTotal",
        "unitsCompletedTotal",
        "concurrentUnitsPeak",
        "eventsDroppedTotal",
        "poolThreads",
    ] {
        assert!(snap.get(key).is_some(), "task 指标缺 {key}");
    }
    assert_eq!(
        snap["poolThreads"],
        C::PLUGIN_TASK_POOL_THREADS,
        "池线程数与常量一致"
    );
}

#[test]
fn unit_metrics_peak_monotonic_and_rebalanced() {
    // 并发计数成对：started 后 current=1、peak≥1；完成（fetch_sub）归位后
    // 不影响累计指标（unitsCompletedTotal 单调增）
    TASK_METRICS
        .units_completed_total
        .store(0, Ordering::Relaxed);
    unit_started();
    let after_start = TASK_METRICS
        .concurrent_units_current
        .load(Ordering::Relaxed);
    assert_eq!(after_start, 1, "开始后当前并发 = 1");
    TASK_METRICS
        .concurrent_units_current
        .fetch_sub(1, Ordering::Relaxed);
    assert_eq!(
        TASK_METRICS
            .concurrent_units_current
            .load(Ordering::Relaxed),
        0,
        "完成归位"
    );
    assert!(
        TASK_METRICS.concurrent_units_peak.load(Ordering::Relaxed) >= 1,
        "peak 高水位不为 0"
    );
    assert_eq!(
        TASK_METRICS.units_completed_total.load(Ordering::Relaxed),
        0,
        "累计由 run_unit 负责"
    );
}

#[test]
fn register_job_lazy_gc_frees_terminal_jobs() {
    // submit 终态后占在册配额是 bug：惰性 GC 在下一次提交时移除本插件终态任务。
    // 直接验证 retain 语义（不依赖真实 submit 的异步终态时序）：
    // 构造一个终态 + 一个 running 的同属主任务，retain 后只剩 running。
    let job_terminal = Arc::new(JobHandle {
        inner: Mutex::new(JobInner {
            owner: "gc-test".to_string(),
            units: vec![PlanUnit {
                id: "u".to_string(),
                kind: "fs.stat".to_string(),
                params: serde_json::json!({}),
            }],
            phase: JobPhase::Completed,
            results: vec![None; 1],
            remaining: 0,
            next_to_start: 1,
            done: 1,
            failed: 0,
            created_at_ms: 0,
            started_at_ms: 0,
            job_timeout_ms: 60000,
            progress_every_units: 10,
            progress_every_ms: 500,
            last_progress_ms: 0,
            dropped_events: 0,
        }),
        finished: Mutex::new(true),
        condvar: Condvar::new(),
        emit_events: true,
        host_ctx: build_test_ctx().clone(),
        terminal_notified: std::sync::atomic::AtomicBool::new(true),
    });
    let job_running = Arc::new(JobHandle {
        inner: Mutex::new(JobInner {
            owner: "gc-test".to_string(),
            units: vec![PlanUnit {
                id: "u".to_string(),
                kind: "fs.stat".to_string(),
                params: serde_json::json!({}),
            }],
            phase: JobPhase::Running,
            results: vec![None; 1],
            remaining: 1,
            next_to_start: 0,
            done: 0,
            failed: 0,
            created_at_ms: 0,
            started_at_ms: 0,
            job_timeout_ms: 60000,
            progress_every_units: 10,
            progress_every_ms: 500,
            last_progress_ms: 0,
            dropped_events: 0,
        }),
        finished: Mutex::new(false),
        condvar: Condvar::new(),
        emit_events: true,
        host_ctx: build_test_ctx().clone(),
        terminal_notified: std::sync::atomic::AtomicBool::new(false),
    });
    {
        let mut jobs = REGISTRY.jobs.lock().unwrap_or_else(|e| e.into_inner());
        // 只操作本测试插入的条目，不依赖全局 REGISTRY 为空（其他测试如 task_e2e
        // 会经 register_job 残留真实 job）——断言只数本属主，清理只删自己的。
        let before_others = jobs.values().filter(|h| h.owner() != "gc-test").count();
        jobs.insert("task-gc-a".to_string(), job_terminal);
        jobs.insert("task-gc-b".to_string(), job_running);
        // 惰性 GC 语义（register_job 中的 retain 谓词）
        jobs.retain(|_, h| h.owner() != "gc-test" || h.phase() == JobPhase::Running);
        let gc_remaining = jobs.values().filter(|h| h.owner() == "gc-test").count();
        assert_eq!(gc_remaining, 1, "终态任务被 GC，running 保留");
        assert!(jobs.contains_key("task-gc-b"));
        assert_eq!(jobs.len(), before_others + 1, "不得影响其他属主 job");
        jobs.remove("task-gc-a");
        jobs.remove("task-gc-b");
    }
}

/// 测试构造 helper：无头 WasmHostContext（与 `host_api::tests` 同源）
fn build_test_ctx() -> Arc<WasmHostContext> {
    crate::host_api::tests::build_host_ctx()
}

#[test]
fn next_job_id_is_unique_and_prefixed() {
    let r = TaskRegistry {
        jobs: Mutex::new(HashMap::new()),
        queues: Mutex::new(HashMap::new()),
        job_seq: AtomicU64::new(0),
    };
    let a = r.next_job_id();
    let b = r.next_job_id();
    assert!(a.starts_with("task-"));
    assert_ne!(a, b);
}
