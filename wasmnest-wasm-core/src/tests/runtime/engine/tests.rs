use super::*;

/// 运行时壳文件（相对 crate 根）——防回接锁的扫描面
///
/// 单形态（2026-10-13）后壳收为一份（`runtime.rs` 本体 + `runtime/component.rs`），
/// 与 `src/lib.rs` 的 `SHELL_FILES` 同源两份（那边供 `binding_surface` 锁判「壳不
/// 得持 bindgen」，这边供本锁判「壳不许自持 Engine 构建」）。
const SHELL_FILES: &[&str] = &["/src/runtime.rs", "/src/runtime/component.rs"];

/// 读源码并剥掉整行 `//` 注释
///
/// 判据只对**代码**生效：文档与注释里提到某个机制名（"instantiate_async 下行为
/// 等价" / "`Store::set_fuel` 在实例化时直接报错"）是解释性文字，不构成"实现又
/// 回来了"的证据。全行注释剥离是最小可靠口径（块注释在本 crate 的这几个文件里
/// 不承载判据，故不处理）。
fn shell_source(relative: &str) -> String {
    let path = format!("{}{}", env!("CARGO_MANIFEST_DIR"), relative);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read shell source {}: {e}", path));
    raw.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// 信号式 trap 开关必须真到达 Engine（配置面 → wasmtime 原语的接线锁）
///
/// 背景：Android 上 ART 经 `libsigchain` 接管信号处理器，信号式 trap 会被判成
/// 「非 wasm 故障」并交回上一个处理器（WebView/crashpad）⇒ 任何 guest trap 变成
/// 宿主进程 SIGILL。移动宿主取 `Some(false)`（显式 libcall 抛 trap，不经信号链）——
/// 本用例钉住「配置值确实进到 Engine」这一步：漏接就是崩溃照旧且无任何报错。
/// `None` 分支同样要留痕：它必须逐字继承 wasmtime 默认（本机 `cfg!(has_native_signals)`）。
#[test]
fn signals_based_traps_tuning_reaches_engine() {
    let mut off = CoreConfig::default();
    off.engine.tuning.signals_based_traps = Some(false);
    let engine_off =
        wasmtime::Engine::new(&build_engine_config(&off, false)).expect("engine (off)");
    assert!(
        !engine_off.get_signals_based_traps(),
        "Some(false) 必须关闭信号式 trap"
    );

    let mut on = CoreConfig::default();
    on.engine.tuning.signals_based_traps = Some(true);
    let engine_on = wasmtime::Engine::new(&build_engine_config(&on, false)).expect("engine (on)");
    assert!(
        engine_on.get_signals_based_traps(),
        "Some(true) 必须开启信号式 trap"
    );

    // 跟随默认组：None = 不调用 API，逐字继承上游默认
    // （与未触碰的 `Config::new()` 逐值对比——比写死 true 更严谨：本判据不假设平台）
    let plain = wasmtime::Engine::new(&wasmtime::Config::new()).expect("engine (plain)");
    let engine_default = wasmtime::Engine::new(&build_engine_config(&CoreConfig::default(), false))
        .expect("engine (default)");
    assert_eq!(
        engine_default.get_signals_based_traps(),
        plain.get_signals_based_traps(),
        "None 必须逐字继承上游默认（不得自作主张）"
    );
}

/// AOT 缓存键：同输入稳定、随源码大小与路径变化（双形态共用同一份判据）
#[test]
fn aot_cache_key_factors_source_size_and_path() {
    let p = Path::new("/tmp/x/plugin.wasm");
    assert_eq!(
        aot_cache_key(p, 1024),
        aot_cache_key(p, 1024),
        "同输入必须稳定"
    );
    assert_ne!(
        aot_cache_key(p, 1024),
        aot_cache_key(p, 2048),
        "缓存键必须随源码大小变化"
    );
    assert_ne!(
        aot_cache_key(p, 1024),
        aot_cache_key(Path::new("/tmp/y/plugin.wasm"), 1024),
        "缓存键必须随路径变化"
    );
}

/// 机制真源确实在引擎模块里（正向锚点：防「锁绿但实现被搬走」）
#[test]
fn engine_module_owns_the_mechanism() {
    let engine_src = shell_source("/src/runtime/engine.rs");
    for needle in [
        // 加载与实例化
        "fn aot_cache_key",
        "c{:016x}.cwasm",
        ".limiter(",
        ".set_fuel(",
        "instantiate_async(",
        // 生命周期观测
        "\"WASM plugin instance created",
        "\"WASM plugin instance dropped",
        // 导出调用判定
        "fn log_trap(",
        "fn trapped(",
        "fn settle_guest_event(",
        "fn start_call_timer(",
        // Engine 构建（桌面 CoreConfig 为唯一真源，移动侧消费同一份）
        "fn build_engine_config(",
        "fn reassert_locked_knobs(",
        "config.consume_fuel(",
    ] {
        assert!(
            engine_src.contains(needle),
            "引擎模块必须持有机制实现 `{needle}`（否则运行时壳里那份就成第二真源）"
        );
    }
}

/// 防回接锁：运行时壳不得重新自持组件引擎机制
///
/// 本批次的全部收益就是「同一份机制」——只要运行时壳里重新长出 Engine 构建
/// 参数、AOT 缓存键、limiter 接线、燃料注入、实例生死日志、导出调用的 trap
/// 判定，或直接的 instantiate 调用，机制就退回两份实现且行为会各自漂移
/// （历史上移动侧就因此漏掉了 debug 燃料放大倍率、Engine 参数漏掉了
/// backtrace 帧数）。锁用文本针脚而非类型系统：运行时壳与引擎之间没有可借用
/// 的类型边界，机制以自由函数 + 参数传递（`InstantiateMode`）表达，只有源码
/// 形态可判。
#[test]
fn runtime_shell_does_not_reimplement_component_engine() {
    const NEEDLES: &[&str] = &[
        // 加载与实例化
        "fn aot_cache_key",
        "c{:016x}.cwasm",
        ".limiter(",
        ".set_fuel(",
        "instantiate_async(",
        ".instantiate(",
        ".start_call()",
        // 生命周期观测
        "\"WASM plugin instance created",
        "\"WASM plugin instance dropped",
        // 导出调用判定
        "fn log_trap(",
        "self.log_trap(",
        "\"WASM activate() call failed",
        "\"WASM invoke_command() call failed",
        // Engine 构建（配置面真源在 config，映射点唯一）
        "fn build_engine_config(",
        "fn reassert_locked_knobs(",
        "config.consume_fuel(",
        "config.memory_reservation(",
        "config.max_wasm_stack(",
        "CacheConfig::new()",
    ];
    for file in SHELL_FILES {
        let src = shell_source(file);
        for needle in NEEDLES {
            assert!(
                !src.contains(needle),
                "运行时壳 `{file}` 重新自持机制 `{needle}`——机制真源在 \
                     `manager/runtime/engine.rs`，运行时壳只做接线"
            );
        }
    }
}
