//! 单元测试面（从 `config.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`config::tests`），私有项可见性不变。
use super::*;

/// 默认值与历史生产常量逐一相等（搬迁/重构的回归锚点）
#[test]
fn defaults_match_legacy_constants() {
    let cfg = CoreConfig::default();
    assert_eq!(cfg.store.fuel_per_call, 32_000_000_000);
    assert_eq!(cfg.store.fuel_debug_multiplier, 32);
    assert_eq!(cfg.store.max_memory_bytes, 64 * 1024 * 1024);
    assert_eq!(cfg.store.max_table_entries, 1_000_000);
    assert_eq!(cfg.store.max_wasm_stack_bytes, 512 * 1024);
    assert_eq!(cfg.store.max_instances, 8);
    assert_eq!(cfg.store.max_memories, 4);
    assert_eq!(cfg.store.max_tables, 16);
    assert!(cfg.engine.consume_fuel);
    assert_eq!(cfg.engine.wasm_backtrace_max_frames, 32);
    assert_eq!(cfg.engine.memory_reservation_bytes, 64 * 1024 * 1024);
    assert!(cfg.engine.compile_cache);
    cfg.validate().expect("默认配置必须合法");
}

/// WASI 面默认全开（用户裁决 2026-10-12：住核心、双端默认开启）——
/// 三项任何一项默认变 false 都是行为静默变更：既有 wasip2/p3 插件会在
/// 实例化阶段缺 import 失败，而配置文件里什么都没写
#[test]
fn wasi_defaults_are_all_open() {
    let wasi = CoreConfig::default().wasi;
    assert!(wasi.enabled, "WASI 面默认必须是开的");
    assert!(wasi.p2, "preview2 注册默认必须是开的");
    assert!(wasi.p3, "preview3 注册默认必须是开的");
    assert_eq!(CoreConfig::default().wasi, WasiConfig::default());
}

/// 外部配置面：只写 `wasi.p3=false` 时其余两项仍为默认开（容器级
/// `serde(default)` + 字段级默认的联合语义）——「只关一项」不得顺手关掉全部
#[test]
fn wasi_config_partial_json_keeps_other_defaults() {
    let cfg: CoreConfig =
        serde_json::from_str(r#"{"wasi":{"p3":false}}"#).expect("partial wasi config must parse");
    assert!(cfg.wasi.enabled, "未写 enabled：保持默认开");
    assert!(cfg.wasi.p2, "未写 p2：保持默认开");
    assert!(!cfg.wasi.p3, "写了的字段必须生效");
    cfg.validate().expect("关闭 p3 是合法配置（灰度/回退用）");
}

/// A 面回归锚点：`EngineTuning` 默认值逐字等于写死前的历史行为——
/// 显式钉死组 = 三个写死字面量，跟随默认组 = 一律 `None`（不调用 wasmtime API）。
/// 任何一个默认值漂移都会让「开放配置」变成「静默行为变更」
#[test]
fn tuning_defaults_match_current_hardcoded_behavior() {
    let tuning = EngineTuning::default();
    // 显式钉死组（runtime.rs 构建 Engine 时的历史字面量）
    assert!(tuning.component_model_async);
    assert_eq!(tuning.backtrace_details, BacktraceDetails::Environment);
    assert!(
        !tuning.memory_may_move,
        "内存预留即硬顶：基址恒定、不允许搬移"
    );
    // 跟随默认组：一律不调用 wasmtime API（否则锁版升级会带进行为变更）
    assert_eq!(tuning.debug_info, None);
    assert_eq!(tuning.native_unwind_info, None);
    assert_eq!(tuning.parallel_compilation, None);
    assert_eq!(tuning.opt_level, None);
    assert_eq!(tuning.profiling, None);
    assert_eq!(tuning.epoch_interruption, None);
    assert_eq!(tuning.component_model_error_context, None);
    assert_eq!(tuning.wasm_threads, None);
    assert_eq!(tuning.wasm_simd, None);
    assert_eq!(tuning.wasm_bulk_memory, None);
    assert_eq!(tuning.wasm_multi_memory, None);
    assert_eq!(tuning.wasm_tail_call, None);
    assert_eq!(tuning.wasm_reference_types, None);
    assert_eq!(tuning.wasm_memory64, None);
    assert_eq!(tuning.signals_based_traps, None);
}

/// `load_or_default`：文件缺失 → 编译期默认；文件非法 → warn + 默认（不阻断启动）
///
/// 两端宿主（含移动 `mobile_core_config`）都经本入口拿配置，非法文件必须回落
/// 而不是报错掉启动；回落同时留 warn（不得静默）
#[test]
fn load_or_default_falls_back_to_compiled_default() {
    let dir = std::env::temp_dir().join(format!("wasm-core-cfg-fallback-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // 缺失文件 → 默认
    let missing = dir.join("not-written-yet.json");
    assert_eq!(CoreConfig::load_or_default(&missing), CoreConfig::default());

    // 非法文件 → 默认（不 panic、不报错）
    let invalid = dir.join("invalid.json");
    std::fs::write(&invalid, r#"{"engine":{"tuning":{"opt_level":"turbo"}}}"#).unwrap();
    assert_eq!(CoreConfig::load_or_default(&invalid), CoreConfig::default());

    // 合法文件 → 文件值（覆盖面不被绕过）
    let ok = dir.join("ok.json");
    std::fs::write(
        &ok,
        r#"{"engine":{"tuning":{"signals_based_traps":false}}}"#,
    )
    .unwrap();
    assert_eq!(
        CoreConfig::load_or_default(&ok)
            .engine
            .tuning
            .signals_based_traps,
        Some(false)
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// `debug_info` 推导规则四分支：显式值优先 / 调试模式推导 / 非调试保持 `None` /
/// 显式 `false` 不被推导翻回（显式配置永不被覆盖）
#[test]
fn tuning_resolve_derives_debug_info_only_for_debug_mode() {
    let base = EngineTuning::default();
    // 非调试模式：不推导（逐字继承 wasmtime 默认 = 不产 DWARF）
    assert_eq!(base.resolve(false).debug_info, None);
    // 调试模式：推导为 true，让 WASMTIME_BACKTRACE_DETAILS 真能拿到 file:line
    assert_eq!(base.resolve(true).debug_info, Some(true));
    // 显式配置优先于推导
    let explicit_true = EngineTuning {
        debug_info: Some(true),
        ..base.clone()
    };
    assert_eq!(explicit_true.resolve(false).debug_info, Some(true));
    let explicit_false = EngineTuning {
        debug_info: Some(false),
        ..base.clone()
    };
    assert_eq!(
        explicit_false.resolve(true).debug_info,
        Some(false),
        "显式 false 不得被调试模式推导翻回（显式配置永不被覆盖）"
    );
    // resolve 不改原值（纯函数）
    assert_eq!(base.debug_info, None);
    // 其余字段逐字透传
    let tuned = EngineTuning {
        opt_level: Some(OptLevel::None),
        profiling: Some(Profiling::JitDump),
        ..base
    };
    let resolved = tuned.resolve(true);
    assert_eq!(resolved.opt_level, Some(OptLevel::None));
    assert_eq!(resolved.profiling, Some(Profiling::JitDump));
    assert!(resolved.component_model_async);
}

/// 配置文件接线：`wasm-core.json` 的 `engine.tuning` 节可解析（枚举按 kebab-case），
/// 未知取值必须报错并带文件路径 + 操作上下文（不得静默回落）
#[test]
fn tuning_loads_from_config_file_and_rejects_invalid_enum() {
    let dir = std::env::temp_dir().join(format!("wasm-core-cfg-tuning-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wasm-core.json");

    std::fs::write(
            &path,
            r#"{"engine":{"tuning":{"component_model_async":true,"backtrace_details":"disable",
                "memory_may_move":true,"debug_info":true,"opt_level":"speed-and-size",
                "profiling":"jit-dump","parallel_compilation":false,"signals_based_traps":false}}}"#,
        )
        .unwrap();
    let cfg = CoreConfig::load_from(&path).expect("合法 tuning 配置应加载成功");
    assert_eq!(
        cfg.engine.tuning.backtrace_details,
        BacktraceDetails::Disable
    );
    assert!(cfg.engine.tuning.memory_may_move);
    assert_eq!(cfg.engine.tuning.debug_info, Some(true));
    assert_eq!(cfg.engine.tuning.opt_level, Some(OptLevel::SpeedAndSize));
    assert_eq!(cfg.engine.tuning.profiling, Some(Profiling::JitDump));
    assert_eq!(cfg.engine.tuning.parallel_compilation, Some(false));
    assert_eq!(cfg.engine.tuning.signals_based_traps, Some(false));

    // 缺省字段回落默认（不因新增字段破坏旧配置文件）
    std::fs::write(&path, r#"{"engine":{"tuning":{"debug_info":true}}}"#).unwrap();
    let cfg = CoreConfig::load_from(&path).expect("只写一个字段应回落其余默认");
    assert_eq!(cfg.engine.tuning.debug_info, Some(true));
    assert!(
        cfg.engine.tuning.component_model_async,
        "未写字段须回落默认"
    );
    assert_eq!(
        cfg.engine.tuning.backtrace_details,
        BacktraceDetails::Environment
    );

    // 非法枚举取值：报错须带文件路径 + 操作上下文（不留「以为生效了」的静默）
    std::fs::write(&path, r#"{"engine":{"tuning":{"opt_level":"turbo"}}}"#).unwrap();
    let err = CoreConfig::load_from(&path).expect_err("未知枚举取值必须报错");
    let msg = format!("{err}");
    assert!(
        msg.contains("解析内核配置文件"),
        "错误须带操作上下文: {msg}"
    );
    assert!(msg.contains("wasm-core.json"), "错误须带文件路径: {msg}");
    std::fs::remove_dir_all(&dir).ok();
}

/// `component_model_async=false` 硬拒（关掉会让随包插件全部实例化失败）
#[test]
fn validate_rejects_component_model_async_disabled() {
    let mut cfg = CoreConfig::default();
    cfg.engine.tuning.component_model_async = false;
    let err = cfg.validate().expect_err("关掉组件异步必须被拒");
    assert!(
        err.contains("component_model_async"),
        "错误须指明字段: {err}"
    );
    assert!(err.contains("wasip3"), "错误须说明后果: {err}");
}

/// 调用模型开关——默认 mutex（回退窗口）；配置文件按 kebab-case
/// 取值覆盖；非法取值必须报错（灰度开关写错不得静默回落）
#[test]
fn call_model_defaults_to_mutex_and_parses_from_config_file() {
    assert_eq!(CoreConfig::default().call_model, CallModel::Mutex);

    let dir = std::env::temp_dir().join(format!("wasm-core-cfg-model-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wasm-core.json");

    std::fs::write(&path, r#"{"call_model":"event-loop"}"#).unwrap();
    let cfg = CoreConfig::load_from(&path).expect("event-loop 取值应可加载");
    assert_eq!(cfg.call_model, CallModel::EventLoop);
    assert_eq!(cfg.call_model.as_str(), "event-loop");

    std::fs::write(&path, r#"{"call_model":"nope"}"#).unwrap();
    let err = CoreConfig::load_from(&path).expect_err("未知取值必须报错");
    assert!(
        format!("{err}").contains("wasm-core.json"),
        "错误须带文件路径: {err}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn load_missing_file_returns_default() {
    let cfg = CoreConfig::load_from(Path::new("/nonexistent/wasm-core.json"))
        .expect("缺失文件应回落默认");
    assert_eq!(cfg, CoreConfig::default());
}

#[test]
fn load_partial_file_fills_defaults_and_tolerates_unknown_fields() {
    let dir = std::env::temp_dir().join(format!("wasm-core-cfg-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wasm-core.json");
    // 只覆盖一个字段 + 携带未知字段
    std::fs::write(
        &path,
        r#"{"store":{"fuel_per_call":1024},"future_field":{"x":1}}"#,
    )
    .unwrap();
    let cfg = CoreConfig::load_from(&path).expect("部分字段 + 未知字段应加载成功");
    assert_eq!(cfg.store.fuel_per_call, 1024);
    assert_eq!(
        cfg.store.max_memory_bytes,
        defaults::MAX_PLUGIN_MEMORY_BYTES
    );
    assert_eq!(cfg.engine, EngineConfig::default());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn load_invalid_json_reports_context() {
    let dir = std::env::temp_dir().join(format!("wasm-core-cfg-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wasm-core.json");
    std::fs::write(&path, "{ not json").unwrap();
    let err = CoreConfig::load_from(&path).expect_err("非法 JSON 必须报错");
    let msg = format!("{err}");
    assert!(
        msg.contains("解析内核配置文件"),
        "错误须带操作上下文: {msg}"
    );
    assert!(msg.contains("wasm-core.json"), "错误须带文件路径: {msg}");
    std::fs::remove_dir_all(&dir).ok();
}

/// 验收：配置文件含非法值（fuel=0）→ 加载报错且带操作上下文；
/// 同一文件里的合法字段不掩盖错误（整体拒绝，不静默回落）
#[test]
fn load_invalid_value_reports_context() {
    let dir = std::env::temp_dir().join(format!("wasm-core-cfg-invalid-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wasm-core.json");
    std::fs::write(&path, r#"{"store":{"fuel_per_call":0}}"#).unwrap();
    let err = CoreConfig::load_from(&path).expect_err("非法值配置必须报错");
    let msg = format!("{err}");
    assert!(msg.contains("内核配置文件"), "错误须带操作上下文: {msg}");
    assert!(msg.contains("非法"), "错误须标明校验失败: {msg}");
    assert!(msg.contains("fuel_per_call"), "错误须指明非法字段: {msg}");
    std::fs::remove_dir_all(&dir).ok();
}

/// 验收：调试模式燃料放大倍率可配置——debug 模式按倍率放大、
/// 非 debug 原样返回（纯逻辑分支，不依赖进程环境变量）
#[test]
fn fuel_budget_for_applies_debug_multiplier() {
    let limits = StoreLimits::default();
    assert_eq!(
        limits.fuel_budget_for(false),
        limits.fuel_per_call,
        "非 debug 不得放大"
    );
    assert_eq!(
        limits.fuel_budget_for(true),
        limits.fuel_per_call * limits.fuel_debug_multiplier,
        "debug 模式须按倍率放大（防 debug 产物被燃料看门狗误杀）"
    );
    // 边界：倍率为 1（合法最小值，validate 允许）时与非 debug 等价
    let no_op = StoreLimits {
        fuel_debug_multiplier: 1,
        ..StoreLimits::default()
    };
    assert_eq!(no_op.fuel_budget_for(true), no_op.fuel_per_call);
}

/// 插件覆盖请求的合并语义——`Some` 字段取请求值、`None` 字段继承配置；
/// `max_wasm_stack_bytes` 不在请求面（Engine 构建期参数）恒继承
#[test]
fn apply_overrides_takes_request_and_inherits_unset_fields() {
    let cfg = StoreLimits::default();
    let request = ResourceOverrides {
        max_memory_bytes: Some(1024),
        fuel_per_call: Some(42),
        ..ResourceOverrides::default()
    };
    let merged = apply_store_overrides(&cfg, &request);
    assert_eq!(merged.max_memory_bytes, 1024, "请求字段须生效");
    assert_eq!(merged.fuel_per_call, 42);
    assert_eq!(merged.max_tables, cfg.max_tables, "未请求字段须继承配置");
    assert_eq!(merged.max_memories, cfg.max_memories);
    assert_eq!(
        merged.max_wasm_stack_bytes, cfg.max_wasm_stack_bytes,
        "栈深为 Engine 参数，恒继承配置"
    );
}

#[test]
fn validate_rejects_zero_fuel_and_reservation_below_memory_cap() {
    let mut cfg = CoreConfig::default();
    cfg.store.fuel_per_call = 0;
    assert!(cfg.validate().unwrap_err().contains("fuel_per_call"));

    let mut cfg = CoreConfig::default();
    cfg.engine.memory_reservation_bytes = (cfg.store.max_memory_bytes - 1) as u64;
    assert!(cfg.validate().unwrap_err().contains("memory_reservation"));
}

/// 与兄弟字段同口径的零值拒绝——max_table_entries / max_wasm_stack_bytes
/// 为 0 也必须在 validate 期报错（不拖到 Engine/Store 构造期的不透明错误）
#[test]
fn validate_rejects_zero_table_entries_and_wasm_stack() {
    let mut cfg = CoreConfig::default();
    cfg.store.max_table_entries = 0;
    assert!(cfg.validate().unwrap_err().contains("max_table_entries"));

    let mut cfg = CoreConfig::default();
    cfg.store.max_wasm_stack_bytes = 0;
    assert!(cfg.validate().unwrap_err().contains("max_wasm_stack_bytes"));
}

/// 燃料预算 × 放大倍率溢出时 saturating 到 u64::MAX（防 debug panic /
/// release 回卷成伪看门狗预算）；校验面拒绝溢出的配置组合
#[test]
fn fuel_budget_saturates_and_validate_rejects_overflowing_config() {
    let limits = StoreLimits {
        fuel_per_call: u64::MAX / 2 + 1,
        fuel_debug_multiplier: u64::MAX,
        ..StoreLimits::default()
    };
    // 乘法溢出 → 饱和而非回卷
    assert_eq!(limits.fuel_budget_for(true), u64::MAX);
    assert_eq!(
        limits.fuel_budget_for(false),
        limits.fuel_per_call,
        "非 debug 不过倍率"
    );

    // 配置面拒绝超产品预算（加载期就判非法）
    let mut cfg = CoreConfig::default();
    cfg.store.fuel_per_call = u64::MAX / 2 + 1;
    cfg.store.fuel_debug_multiplier = u64::MAX;
    assert!(
        cfg.validate().unwrap_err().contains("溢出"),
        "乘积溢出配置必须在 validate 期被拒: {:?}",
        cfg.validate()
    );
}

/// 直接调用面就不该拿到超限值：`apply_overrides` 自身钳制到当前配置，
/// 不依赖 framework 记得 clamp——放宽请求直接被钳回，收紧请求保留
#[test]
fn apply_overrides_clamps_to_self_without_framework() {
    let cfg = StoreLimits::default();
    let relaxed = ResourceOverrides {
        max_memory_bytes: Some(cfg.max_memory_bytes * 2),
        fuel_per_call: Some(cfg.fuel_per_call * 2),
        max_tables: Some(cfg.max_tables * 2),
        ..ResourceOverrides::default()
    };
    let merged = apply_store_overrides(&cfg, &relaxed);
    assert_eq!(
        merged.max_memory_bytes, cfg.max_memory_bytes,
        "放宽请求须被钳回配置值"
    );
    assert_eq!(merged.fuel_per_call, cfg.fuel_per_call);
    assert_eq!(merged.max_tables, cfg.max_tables);

    let tightened = ResourceOverrides {
        max_memory_bytes: Some(1024),
        ..ResourceOverrides::default()
    };
    assert_eq!(
        apply_store_overrides(&cfg, &tightened).max_memory_bytes,
        1024,
        "收紧请求须保留"
    );
}

/// 显式 `Some(0)` 不是合法资源限制，回落继承配置值（防实例化期不透明
/// wasmtime 错误）——覆盖请求面与 None 语义一致
#[test]
fn apply_overrides_treats_explicit_zero_as_inherit() {
    let cfg = StoreLimits::default();
    let zeros = ResourceOverrides {
        max_memory_bytes: Some(0),
        fuel_per_call: Some(0),
        max_tables: Some(0),
        ..ResourceOverrides::default()
    };
    let merged = apply_store_overrides(&cfg, &zeros);
    assert_eq!(
        merged.max_memory_bytes, cfg.max_memory_bytes,
        "Some(0) 必须继承配置值"
    );
    assert_eq!(merged.fuel_per_call, cfg.fuel_per_call);
    assert_eq!(merged.max_tables, cfg.max_tables);
}

#[test]
fn clamped_within_takes_field_wise_min() {
    let ceiling = StoreLimits::default();
    let request = StoreLimits {
        fuel_per_call: ceiling.fuel_per_call * 2, // 放宽请求 → 钳回
        max_memory_bytes: 1024,                   // 收紧请求 → 保留
        ..StoreLimits::default()
    };
    let clamped = request.clamped_within(&ceiling);
    assert_eq!(clamped.fuel_per_call, ceiling.fuel_per_call);
    assert_eq!(clamped.max_memory_bytes, 1024);
    assert_eq!(clamped.max_tables, ceiling.max_tables);
}
