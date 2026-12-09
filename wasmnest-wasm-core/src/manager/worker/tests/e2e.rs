//! worker 调度器端到端：真实 wasmtime + 真实 job 线程 + 自持夹具产物
//!
//! 驱动链（内核直驱，不经桌面装配面的 `PluginHost`）：
//!
//! ```text
//! 主插件夹具 worker.submit → host-worker.submit（权限门 + 调度器）
//!   → job 线程（编译 → 新建 Store → 实例化 → worker.run → 丢弃 Store）
//!   → PluginServices::dispatch_worker_event（用例替身截获）
//!   → 用例把事件交给主插件的可选导出 events-worker#on-worker-event
//!   → 夹具攒起来 → worker.events 取回断言
//! ```

use super::*;
#[cfg(feature = "desktop-assembly")]
use crate::config::ResourceOverrides;
use crate::host_api::context::PluginServices;
#[cfg(feature = "desktop-assembly")]
use crate::manager::runtime::fixture_target::{build_wasip2_fixture, build_wasip3_fixture};
use crate::manager::runtime::{LoadedWasmPlugin, WasmRuntime};
use crate::permission::PERMISSION_WORKER_RUN;
use crate::system::constants::{
    PLUGIN_WORKER_INPUT_MAX_BYTES, PLUGIN_WORKER_MAX_CONCURRENT_PER_PLUGIN,
    PLUGIN_WORKER_OUTPUT_MAX_BYTES, PLUGIN_WORKER_QUEUE_DEPTH,
};
use crate::test_support::setup_wasm_runtime;
use std::pin::Pin;
use std::sync::mpsc;
use std::time::Instant;

/// 主插件夹具的插件 ID（权限按它授予）
const PID: &str = "com.wasmnest.worker-fixture";
const SPIN_WORKER: &str = "spin-worker";
const ECHO_WORKER: &str = "echo-worker";
/// 插件包 `worker/` 目录下的文件名
const GUEST_FILE: &str = "guest.wasm";
/// 把 job 钉在运行态的时长：够用例做完断言，又不拖慢整轮
const SPIN_MS: u64 = 900;

// ==================== 宿主服务替身 ====================

/// 截获 worker 终态事件的宿主服务替身（其余面与本用例无关，一律不接线）
struct CaptureServices {
    events: mpsc::Sender<(String, serde_json::Value)>,
}

impl PluginServices for CaptureServices {
    fn dispatch_worker_event(&self, plugin_id: String, event: serde_json::Value) {
        // 非阻塞：投递侧若在这里等待，会和驱动主插件的用例线程互等。用例结束时
        // 接收端可能已随装配一起丢弃，发送失败属正常收尾。
        let _ = self.events.send((plugin_id, event));
    }

    fn mark_plugin_error(&self, plugin_id: String, error: String) {
        let _ = (plugin_id, error);
    }

    fn register_plugin_timer(&self, plugin_id: String, interval_secs: u64, command: String) {
        let _ = (plugin_id, interval_secs, command);
    }

    fn dispatch_process_done(&self, plugin_id: String, event: serde_json::Value) {
        let _ = (plugin_id, event);
    }

    fn dispatch_task_event(&self, plugin_id: String, event: serde_json::Value) {
        let _ = (plugin_id, event);
    }

    fn install_cli(
        &self,
        plugin_id: String,
        file_name: String,
        bin_dir: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + '_>> {
        let _ = (plugin_id, file_name, bin_dir);
        Box::pin(async { Err("not wired in worker scheduler tests".to_string()) })
    }

    fn uninstall_cli(
        &self,
        plugin_id: String,
        file_name: String,
        bin_dir: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>> {
        let _ = (plugin_id, file_name, bin_dir);
        Box::pin(async { Err("not wired in worker scheduler tests".to_string()) })
    }

    fn plugin_resource_dir(
        &self,
        plugin_id: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + '_>> {
        let _ = plugin_id;
        Box::pin(async { Err("not wired in worker scheduler tests".to_string()) })
    }

    fn register_path(
        &self,
        plugin_id: String,
        dir: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>> {
        let _ = (plugin_id, dir);
        Box::pin(async { Err("not wired in worker scheduler tests".to_string()) })
    }

    fn unregister_path(
        &self,
        plugin_id: String,
        dir: String,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>> {
        let _ = (plugin_id, dir);
        Box::pin(async { Err("not wired in worker scheduler tests".to_string()) })
    }
}

// ==================== 脚手架 ====================

/// 一次端到端的装配：主插件实例 + 调度器 + 事件截获通道 + 插件包目录
struct Harness {
    plugin: LoadedWasmPlugin,
    workers: Arc<WorkerScheduler>,
    events: mpsc::Receiver<(String, serde_json::Value)>,
    /// 已交给主插件的事件（用例按 job id 取）
    arrived: Vec<serde_json::Value>,
    host_ctx: Arc<WasmHostContext>,
    /// 保持存活：引擎与调度器随运行时壳存活
    _runtime: WasmRuntime,
    _dir: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
}

/// worker 夹具产物（`world worker-guest`，wasip3）
fn guest_bytes() -> Vec<u8> {
    build_wasip3_fixture("worker-guest", "wasmnest_fixture_worker_guest")
}

/// 同一份 worker 夹具的 **wasip2** 产物（负例：worker linker 只装 p3）
fn wasip2_guest_bytes() -> Vec<u8> {
    build_wasip2_fixture("worker-guest", "wasmnest_fixture_worker_guest")
}

/// 违规 worker 夹具产物（导出 `worker.run` 的同时 import `host-log`，wasip3）
fn host_import_bytes() -> Vec<u8> {
    build_wasip3_fixture("worker-host-import", "wasmnest_fixture_worker_host_import")
}

/// 让 job 忙等 [`SPIN_MS`] 毫秒的输入
fn spin_input() -> String {
    serde_json::json!({ "op": "spin", "ms": SPIN_MS }).to_string()
}

/// 装配一次端到端：`files` 是写进插件包 `worker/` 目录的 `(文件名, 字节)`；
/// `grant_worker_run` 决定是否给主插件授予 `worker:run`
fn harness(decls: Vec<WorkerDecl>, files: &[(&str, Vec<u8>)], grant_worker_run: bool) -> Harness {
    let (runtime, host_ctx) = setup_wasm_runtime();
    let rt = tokio::runtime::Runtime::new().expect("create test runtime");
    let (tx, rx) = mpsc::channel();
    let dir = tempfile::tempdir().expect("plugin dir");
    std::fs::create_dir_all(dir.path().join("worker")).expect("create worker dir");
    for (file, bytes) in files {
        std::fs::write(dir.path().join("worker").join(file), bytes).expect("write worker wasm");
    }

    let main = build_wasip3_fixture("worker-main", "wasmnest_fixture_worker_main");
    let component = runtime
        .compile_component(&main)
        .expect("compile worker-main fixture");
    let plugin = rt.block_on(async {
        if grant_worker_run {
            host_ctx.grant_permissions(PID, &[PERMISSION_WORKER_RUN.to_string()]);
        }
        host_ctx
            .set_services(Arc::new(CaptureServices { events: tx }))
            .await;
        runtime
            .instantiate_component(&component, PID, host_ctx.clone(), &[], None)
            .expect("instantiate worker-main fixture")
    });

    let workers = runtime.workers().clone();
    workers.declare(PID, WorkerSet::new(dir.path(), decls));
    Harness {
        plugin,
        workers,
        events: rx,
        arrived: Vec::new(),
        host_ctx,
        _runtime: runtime,
        _dir: dir,
        _rt: rt,
    }
}

impl Harness {
    /// 经主插件命令面调用一次导出
    fn invoke(&mut self, command: &str, args: serde_json::Value) -> serde_json::Value {
        let raw = self
            .plugin
            .invoke_command(command, &args.to_string())
            .expect("guest command call must not trap");
        serde_json::from_str(&raw).expect("guest command must return JSON")
    }

    /// 经主插件提交一个 job（走真实的 `host-worker.submit`：权限门 + 调度器）
    fn submit(&mut self, worker: &str, input: &str) -> Result<String, String> {
        let reply = self.invoke(
            "worker.submit",
            serde_json::json!({ "worker": worker, "input": input }),
        );
        outcome(&reply, "jobId")
    }

    /// 经主插件取消一个 job（走真实的 `host-worker.cancel`）
    fn cancel(&mut self, job_id: &str) -> Result<(), String> {
        let reply = self.invoke("worker.cancel", serde_json::json!({ "jobId": job_id }));
        outcome(&reply, "ok").map(|_| ())
    }

    /// 把已到达的事件交给主插件的可选导出（模拟桌面装配面的投递路由）
    fn pump(&mut self) {
        while let Ok((_, event)) = self.events.try_recv() {
            let delivered = self
                .plugin
                .on_worker_event(&event.to_string())
                .expect("delivering a worker event must not trap");
            assert!(delivered, "主插件夹具必须导出 events-worker");
            self.arrived.push(event);
        }
    }

    /// 等待指定 job 的终态事件（job 线程 → 宿主服务替身 → 本线程 → 主插件）
    fn wait_event(&mut self, job_id: &str) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            self.pump();
            if let Some(index) = self
                .arrived
                .iter()
                .position(|event| event["jobId"] == job_id)
            {
                return self.arrived.remove(index);
            }
            assert!(
                Instant::now() < deadline,
                "等待 worker 终态事件超时: job {job_id}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// 等待调度器计数满足条件
    fn wait_stats(&mut self, satisfied: impl Fn(&WorkerStats) -> bool, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            self.pump();
            let stats = self.workers.snapshot();
            if satisfied(&stats) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "等待调度器计数超时（{what}），当前 {stats:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// 从主插件命令的回复里取一个字段（`{"error": ...}` 形状即失败）
fn outcome(reply: &serde_json::Value, field: &str) -> Result<String, String> {
    match (reply.get(field), reply.get("error")) {
        (Some(value), _) => Ok(value.as_str().unwrap_or_default().to_string()),
        (None, Some(error)) => Err(error.as_str().unwrap_or_default().to_string()),
        (None, None) => panic!("unexpected guest reply: {reply}"),
    }
}

// ==================== 用例 ====================

/// 成功路径：job 的输出原样回到主插件，主插件在 job 前后照常服务
#[test]
fn succeeded_job_carries_output_back_to_the_plugin() {
    let mut h = harness(
        vec![decl(ECHO_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );

    let job_id = h
        .submit(ECHO_WORKER, r#"{"op":"echo","text":"hello worker"}"#)
        .expect("submit is accepted");
    let event = h.wait_event(&job_id);

    assert_eq!(event["state"], "succeeded", "event: {event}");
    assert!(
        event.get("error").is_none(),
        "succeeded 不得带 error: {event}"
    );
    let output: serde_json::Value = serde_json::from_str(
        event["output"]
            .as_str()
            .expect("output is the worker's JSON string"),
    )
    .expect("worker output is JSON");
    assert_eq!(output["echo"], "hello worker");

    // 主插件实例在 job 前后都可用，并且确实收到了这条事件
    assert_eq!(h.invoke("ping", serde_json::json!({}))["pong"], true);
    let drained = h.invoke("worker.events", serde_json::json!({}));
    assert_eq!(
        drained["events"].as_array().map(Vec::len),
        Some(1),
        "主插件夹具应恰好收到一条终态事件: {drained}"
    );

    let stats = h.workers.snapshot();
    assert_eq!(
        (
            stats.submitted,
            stats.succeeded,
            stats.failed,
            stats.canceled
        ),
        (1, 1, 0, 0)
    );
    assert!(
        stats.fuel_consumed_total > 0,
        "job 级燃料记账必须落账: {stats:?}"
    );
    assert!(
        stats.memory_peak_bytes_max > 0,
        "job 级内存峰值必须落账: {stats:?}"
    );
}

/// 输入与输出两个上限的边界：恰好到上限放行，超出即拒
#[test]
fn input_and_output_limits_are_enforced_at_the_boundary() {
    let mut h = harness(
        vec![decl(ECHO_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );

    // 输入恰好 1 MiB：受理并成功（回显比输入短几个字节，输出不超限）
    let wrapper = r#"{"op":"echo","text":""#;
    let closing = r#""}"#;
    let text = "x".repeat(PLUGIN_WORKER_INPUT_MAX_BYTES - wrapper.len() - closing.len());
    let at_limit = format!("{wrapper}{text}{closing}");
    assert_eq!(at_limit.len(), PLUGIN_WORKER_INPUT_MAX_BYTES);
    let job_id = h
        .submit(ECHO_WORKER, &at_limit)
        .expect("恰好到上限的输入必须受理");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "succeeded", "event: {event}");

    // 输出超限一个字节：运行期失败
    let overflow = h
        .submit(
            ECHO_WORKER,
            &format!(
                r#"{{"op":"big-output","n":{}}}"#,
                PLUGIN_WORKER_OUTPUT_MAX_BYTES
            ),
        )
        .expect("输出大小由 worker 运行决定，提交阶段不拒");
    let event = h.wait_event(&overflow);
    assert_eq!(event["state"], "failed", "event: {event}");
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("输出超限"),
        "失败原因必须点名输出超限，got: {error}"
    );

    // 输出恰好压在线内：成功
    let within = PLUGIN_WORKER_OUTPUT_MAX_BYTES - 64;
    let job_id = h
        .submit(
            ECHO_WORKER,
            &format!(r#"{{"op":"big-output","n":{within}}}"#),
        )
        .expect("submit is accepted");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "succeeded", "event: {event}");

    let stats = h.workers.snapshot();
    assert_eq!((stats.succeeded, stats.failed), (2, 1));
}

/// worker linker 确实挂了 WASI：job 里读得到时钟
#[test]
fn wasi_builtins_are_linked_for_workers() {
    let mut h = harness(
        vec![decl(ECHO_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );
    let job_id = h
        .submit(ECHO_WORKER, r#"{"op":"wasi-clock"}"#)
        .expect("submit");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "succeeded", "event: {event}");
    let output: serde_json::Value =
        serde_json::from_str(event["output"].as_str().unwrap()).expect("worker output is JSON");
    assert_eq!(output["wasi"], true);
    assert!(
        output["since_epoch_secs"].as_u64().unwrap_or(0) > 1_600_000_000,
        "墙钟应返回真实时间: {output}"
    );
}

/// worker 产物是 **wasip3** 组件：导入面只有 `wasi:*@0.3.0`，一个 p2 接口都没有
///
/// 钉住「worker 契约目标 = WASI 0.3」（`wit/worker.wit`）：夹具构建目标一旦退回
/// wasip2（或平台侧按 p2 出 worker 产物），这里立刻转红，而不是等实例化期才以
/// 「unknown import」的形式暴露。
#[test]
fn worker_artifact_imports_only_wasip3() {
    let (runtime, _host_ctx) = setup_wasm_runtime();
    let component = runtime
        .compile_component(&guest_bytes())
        .expect("compile worker fixture");
    let wasi_imports: Vec<String> = component
        .component_type()
        .imports(runtime.engine())
        .map(|(name, _)| name.to_string())
        .filter(|name| name.starts_with("wasi:"))
        .collect();
    assert!(
        !wasi_imports.is_empty(),
        "worker 产物必须 import WASI（std 的时钟 / 随机 / stdio），否则本用例空转"
    );
    for name in &wasi_imports {
        assert!(
            name.ends_with("@0.3.0"),
            "worker 产物只允许 wasip3 接口（`wasi:*@0.3.0`），got: {name}"
        );
    }
}

/// 同一份 worker 夹具的 wasip2 产物：worker linker 只装 WASI 0.3 ⇒ 实例化期即失败
///
/// 「不再是 wasip2」的运行时证据：p2 面不为 worker 装配，失败文案点名重建目标，
/// 而不是让 p2 产物在 p3 面旁边静默跑起来。
#[test]
fn wasip2_worker_artifact_is_rejected_at_instantiation() {
    let mut h = harness(
        vec![decl(ECHO_WORKER, "p2.wasm", None)],
        &[("p2.wasm", wasip2_guest_bytes())],
        true,
    );
    let job_id = h
        .submit(ECHO_WORKER, r#"{"op":"echo","text":"p2"}"#)
        .expect("提交阶段只看声明，不看产物形态");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "failed", "event: {event}");
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("实例化失败"),
        "p2 产物必须在实例化期被拒，got: {error}"
    );
    assert!(
        error.contains("wasip3"),
        "失败文案必须点名 wasip3 重建指引，got: {error}"
    );
    assert!(event.get("output").is_none(), "未跑起来的 job 不得有输出");
}

/// guest trap = job 级失败：终态带根因，主插件与后续 job 都不受影响
#[test]
fn guest_trap_reports_failed_with_the_root_cause() {
    let mut h = harness(
        vec![decl(ECHO_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );
    let job_id = h.submit(ECHO_WORKER, r#"{"op":"panic"}"#).expect("submit");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "failed", "event: {event}");
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("unreachable"),
        "Rust panic 的根因是 unreachable trap，got: {error}"
    );
    assert!(event.get("output").is_none(), "失败不得带 output: {event}");

    // 失败不外溢：主插件照常，下一个 job 照常
    assert_eq!(h.invoke("ping", serde_json::json!({}))["pong"], true);
    let next = h
        .submit(ECHO_WORKER, r#"{"op":"upper","text":"still alive"}"#)
        .expect("submit");
    let event = h.wait_event(&next);
    assert_eq!(event["state"], "succeeded", "event: {event}");
    assert!(event["output"].as_str().unwrap().contains("STILL ALIVE"));
}

/// 声明里的燃料覆盖只收紧：超预算的计算被看门狗终结，job 以失败收场
#[test]
fn fuel_override_bounds_a_runnable_job() {
    let tight = ResourceOverrides {
        fuel_per_call: Some(5_000_000),
        ..ResourceOverrides::default()
    };
    let mut h = harness(
        vec![decl(ECHO_WORKER, GUEST_FILE, Some(tight))],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );
    let job_id = h
        .submit(ECHO_WORKER, r#"{"op":"burn","iters":4000000000}"#)
        .expect("submit");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "failed", "event: {event}");
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("all fuel consumed"),
        "失败原因必须是燃料耗尽，got: {error}"
    );

    // 同一份预算跑得完的小活照常成功——拒绝的是计算量，不是产物
    let small = h
        .submit(ECHO_WORKER, r#"{"op":"burn","iters":10000}"#)
        .expect("submit");
    let event = h.wait_event(&small);
    assert_eq!(event["state"], "succeeded", "event: {event}");
}

/// 声明里的内存覆盖只收紧：超过上限的分配被 limiter 拒绝，job 以失败收场
#[test]
fn memory_override_bounds_allocation() {
    let tight = ResourceOverrides {
        max_memory_bytes: Some(4 * 1024 * 1024),
        ..ResourceOverrides::default()
    };
    let mut h = harness(
        vec![decl(ECHO_WORKER, GUEST_FILE, Some(tight))],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );

    let job_id = h
        .submit(ECHO_WORKER, r#"{"op":"alloc","mb":64}"#)
        .expect("submit");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "failed", "event: {event}");

    let small = h
        .submit(ECHO_WORKER, r#"{"op":"alloc","mb":1}"#)
        .expect("submit");
    let event = h.wait_event(&small);
    assert_eq!(event["state"], "succeeded", "event: {event}");
}

/// 深递归在 job 里确定性栈溢出：只废掉这一个 job
#[test]
fn deep_recursion_fails_inside_the_job_only() {
    let mut h = harness(
        vec![decl(ECHO_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );
    let job_id = h
        .submit(ECHO_WORKER, r#"{"op":"recurse"}"#)
        .expect("submit");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "failed", "event: {event}");
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("call stack exhausted"),
        "失败原因必须是栈溢出，got: {error}"
    );

    let next = h
        .submit(ECHO_WORKER, r#"{"op":"echo","text":"ok"}"#)
        .expect("submit");
    assert_eq!(h.wait_event(&next)["state"], "succeeded");
}

/// worker linker 只注册 WASI：携带宿主 import 的产物在实例化期就失败
#[test]
fn artifact_with_host_import_is_rejected_at_instantiation() {
    let mut h = harness(
        vec![decl("leaky", "leaky.wasm", None)],
        &[("leaky.wasm", host_import_bytes())],
        true,
    );
    let job_id = h.submit("leaky", "{}").expect("submit");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "failed", "event: {event}");
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("实例化失败"),
        "携带宿主 import 的 worker 必须在实例化期被拒，got: {error}"
    );
    assert!(event.get("output").is_none(), "未跑起来的 job 不得有输出");
}

/// 不是 worker 组件的产物（没有 `worker.run` 可用）同样在实例化期被拒
#[test]
fn non_worker_artifact_is_rejected() {
    let main = build_wasip3_fixture("worker-main", "wasmnest_fixture_worker_main");
    let mut h = harness(
        vec![decl("impostor", "impostor.wasm", None)],
        &[("impostor.wasm", main)],
        true,
    );
    let job_id = h.submit("impostor", "{}").expect("submit");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "failed", "event: {event}");
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("实例化失败"),
        "非 worker 产物必须在实例化期被拒，got: {error}"
    );
}

/// worker wasm 不可读、或经符号链接逃出插件包目录：拒绝执行
#[test]
fn missing_or_escaping_artifact_is_rejected() {
    let mut h = harness(vec![decl("ghost", "ghost.wasm", None)], &[], true);
    let job_id = h.submit("ghost", "{}").expect("提交阶段只看声明，不看文件");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "failed", "event: {event}");
    assert!(
        event["error"].as_str().unwrap_or("").contains("不可读"),
        "缺文件必须显性失败: {event}"
    );

    // 插件包外放一份真实产物，再让 worker/ 里的符号链接指过去
    let outside = tempfile::tempdir().expect("outside dir");
    let target = outside.path().join("real.wasm");
    std::fs::write(&target, guest_bytes()).expect("write outside wasm");
    h.workers.declare(
        PID,
        WorkerSet::new(h._dir.path(), vec![decl("escape", "escape.wasm", None)]),
    );
    std::fs::create_dir_all(h._dir.path().join("worker")).expect("create worker dir");
    std::os::unix::fs::symlink(&target, h._dir.path().join("worker").join("escape.wasm"))
        .expect("symlink out of the plugin dir");

    let job_id = h.submit("escape", "{}").expect("submit");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "failed", "event: {event}");
    assert!(
        event["error"]
            .as_str()
            .unwrap_or("")
            .contains("逃出插件包目录"),
        "符号链接逃逸必须显性失败: {event}"
    );
}

/// 运行中的 job 数按插件封顶、全局封顶；超出的排队而不是被拒
#[test]
fn running_jobs_are_capped_per_plugin_and_globally() {
    let mut h = harness(
        vec![decl(SPIN_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );
    // 另一个声明了同一 worker 的插件：直接经调度器提交，不经主插件命令面
    const OTHER: &str = "com.wasmnest.worker-fixture-other";
    let other_dir = tempfile::tempdir().expect("other plugin dir");
    std::fs::create_dir_all(other_dir.path().join("worker")).expect("create worker dir");
    std::fs::write(
        other_dir.path().join("worker").join(GUEST_FILE),
        guest_bytes(),
    )
    .expect("write worker wasm");
    h.workers.declare(
        OTHER,
        WorkerSet::new(other_dir.path(), vec![decl(SPIN_WORKER, GUEST_FILE, None)]),
    );
    let submit_other = |h: &Harness| {
        h.workers.submit(WorkerRequest {
            plugin_id: OTHER,
            worker: SPIN_WORKER,
            input: spin_input(),
            host: h.host_ctx.clone(),
        })
    };

    let mut own = Vec::new();
    for _ in 0..PLUGIN_WORKER_MAX_CONCURRENT_PER_PLUGIN {
        own.push(h.submit(SPIN_WORKER, &spin_input()).expect("submit"));
    }
    let stats = h.workers.snapshot();
    assert_eq!(
        (stats.running, stats.waiting),
        (PLUGIN_WORKER_MAX_CONCURRENT_PER_PLUGIN as u64, 0),
        "单插件并发位：{stats:?}"
    );

    // 同一插件再提交：拿不到并发位，排队
    own.push(h.submit(SPIN_WORKER, &spin_input()).expect("submit"));
    let stats = h.workers.snapshot();
    assert_eq!((stats.running, stats.waiting), (4, 1), "{stats:?}");

    // 另一个插件有自己的并发位
    let mut foreign = Vec::new();
    for _ in 0..PLUGIN_WORKER_MAX_CONCURRENT_PER_PLUGIN {
        foreign.push(submit_other(&h).expect("submit"));
    }
    let stats = h.workers.snapshot();
    assert_eq!(
        (stats.running, stats.waiting),
        (8, 1),
        "全局并发位：{stats:?}"
    );

    // 全局并发已满：任何插件再提交都只能排队
    foreign.push(submit_other(&h).expect("submit"));
    let stats = h.workers.snapshot();
    assert_eq!((stats.running, stats.waiting), (8, 2), "{stats:?}");

    // 清场：排队中的立即收场，运行中的跑完当前自旋后收场
    for job_id in &own {
        h.cancel(job_id).expect("cancel own job");
    }
    for job_id in &foreign {
        h.workers.cancel(OTHER, job_id).expect("cancel other job");
    }
    let stats = h.workers.snapshot();
    assert_eq!(stats.waiting, 0, "取消后不得留排队 job: {stats:?}");

    let mut canceled = 0;
    for job_id in own.iter().chain(&foreign) {
        let event = h.wait_event(job_id);
        assert_eq!(event["state"], "canceled", "event: {event}");
        assert!(
            event.get("output").is_none(),
            "取消的 job 不得带输出: {event}"
        );
        canceled += 1;
    }
    h.wait_stats(|stats| stats.running == 0, "在途 job 清零");
    assert_eq!(canceled, 10);
    assert_eq!(h.workers.snapshot().canceled, 10);
}

/// 在途 job 数达队列上限后，提交被同步拒绝；取消让排队中的 job 立即收场
#[test]
fn in_flight_jobs_are_capped_at_the_queue_depth() {
    let mut h = harness(
        vec![decl(SPIN_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );

    let mut ids = Vec::new();
    for _ in 0..PLUGIN_WORKER_QUEUE_DEPTH {
        ids.push(
            h.submit(SPIN_WORKER, &spin_input())
                .expect("队列未满时必须受理"),
        );
    }
    let overflow = h
        .submit(SPIN_WORKER, &spin_input())
        .expect_err("在途 job 数达队列上限后必须拒绝");
    assert!(
        overflow.contains("队列已满"),
        "拒绝原因必须是队列已满，got: {overflow}"
    );
    let stats = h.workers.snapshot();
    assert_eq!(stats.submitted, PLUGIN_WORKER_QUEUE_DEPTH as u64);
    assert_eq!(stats.rejected_queue_full, 1);

    for job_id in &ids {
        h.cancel(job_id).expect("cancel");
    }
    assert_eq!(h.workers.snapshot().waiting, 0, "取消后排队 job 立即出队");
    for job_id in ids {
        let event = h.wait_event(&job_id);
        assert_eq!(event["state"], "canceled", "event: {event}");
    }
    h.wait_stats(|stats| stats.running == 0, "在途 job 清零");
}

/// 取消运行中的 job：不抢占，跑完后按 canceled 收场且不带回输出
#[test]
fn canceling_a_running_job_reports_canceled_and_drops_the_output() {
    let mut h = harness(
        vec![decl(SPIN_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );
    let job_id = h.submit(SPIN_WORKER, &spin_input()).expect("submit");
    h.cancel(&job_id).expect("cancel");

    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "canceled", "event: {event}");
    assert!(
        event.get("output").is_none(),
        "取消的 job 不得带输出: {event}"
    );
    let stats = h.workers.snapshot();
    assert_eq!((stats.canceled, stats.succeeded, stats.running), (1, 0, 0));
}

/// 撤销声明（插件停用）：在途 job 不再投递终态，之后的提交被拒
#[test]
fn revoking_declarations_abandons_in_flight_jobs_without_delivery() {
    let mut h = harness(
        vec![
            decl(SPIN_WORKER, GUEST_FILE, None),
            decl(ECHO_WORKER, GUEST_FILE, None),
        ],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );
    h.submit(SPIN_WORKER, &spin_input()).expect("submit");

    h.workers.forget(PID);

    let rejected = h
        .submit(ECHO_WORKER, r#"{"op":"echo","text":"late"}"#)
        .expect_err("撤销声明后提交必须被拒");
    assert!(
        rejected.contains("未声明"),
        "撤销声明后提交必须显性失败，got: {rejected}"
    );

    // 在途 job 跑完后按取消收场，但终态不再投递
    h.wait_stats(
        |stats| stats.canceled == 1 && stats.events_dropped == 1,
        "在途 job 收场且终态被丢弃",
    );
    h.pump();
    assert!(
        h.arrived.is_empty(),
        "撤销后的 job 不得再投递终态: {:?}",
        h.arrived
    );
}

/// 重新登记声明（实例重建）：上一代实例的在途 job 作废，新提交照常
#[test]
fn redeclaring_abandons_jobs_of_the_previous_instance() {
    let decls = vec![
        decl(SPIN_WORKER, GUEST_FILE, None),
        decl(ECHO_WORKER, GUEST_FILE, None),
    ];
    let mut h = harness(decls.clone(), &[(GUEST_FILE, guest_bytes())], true);
    h.submit(SPIN_WORKER, &spin_input()).expect("submit");

    h.workers.declare(PID, WorkerSet::new(h._dir.path(), decls));

    let fresh = h
        .submit(ECHO_WORKER, r#"{"op":"echo","text":"new instance"}"#)
        .expect("重新登记后提交必须受理");
    let event = h.wait_event(&fresh);
    assert_eq!(event["state"], "succeeded", "event: {event}");

    // 上一代的 job：收场但不投递
    h.wait_stats(
        |stats| stats.canceled == 1 && stats.events_dropped == 1,
        "上一代 job 收场且终态被丢弃",
    );
    h.pump();
    assert!(
        h.arrived.is_empty(),
        "除已取走的新 job 终态外不得再有别的终态（上一代 job 不投递）: {:?}",
        h.arrived
    );
}

/// `worker:run` 是准入门：没授权时提交与取消都在权限门被拒
#[test]
fn worker_runs_require_the_worker_run_permission() {
    let mut h = harness(
        vec![decl(ECHO_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        false,
    );

    let denied = h
        .submit(ECHO_WORKER, r#"{"op":"echo","text":"nope"}"#)
        .expect_err("未授权必须被拒");
    assert!(
        denied.contains("permission denied") && denied.contains(PERMISSION_WORKER_RUN),
        "错误必须点名缺的权限，got: {denied}"
    );
    let denied = h.cancel("any-job").expect_err("未授权必须被拒");
    assert!(denied.contains("permission denied"), "got: {denied}");
    assert_eq!(h.workers.snapshot().submitted, 0);
}

// ==================== 实测探针（默认不跑） ====================

/// 实测探针：把一份真实的 worker wasm 经调度器跑若干输入，打印每次的墙钟耗时、
/// 燃料与内存峰值，并量出 job 运行期间主插件的响应延迟（验证「主实例不被阻塞」）
///
/// 默认不跑，只在显式要求实测时用两个环境变量点名单次执行：
///
/// ```text
/// WASMNEST_WORKER_PROBE_WASM=<worker wasm 路径> \
/// WASMNEST_WORKER_PROBE_CASES=<文件名>=<源文件路径>[;...] \
/// WASMNEST_WORKER_PROBE_REPEATS=<每个用例的次数，缺省 3> \
/// cargo test --offline --lib -- --ignored --nocapture worker_probe
/// ```
///
/// 输入约定：worker 收 `{"filePath": <文件名>, "source": <源文件内容>}`，回 JSON
/// 字符串。每个用例一个全新调度器——快照里的燃料总量即该用例的燃料，内存峰值
/// 最大值即该用例的峰值。第 0 次含 worker 组件的首次装载（冷），其后为热态。
#[test]
#[ignore = "measurement probe: set WASMNEST_WORKER_PROBE_WASM and WASMNEST_WORKER_PROBE_CASES to run"]
fn worker_probe_measures_real_inputs() {
    let wasm_path =
        std::env::var("WASMNEST_WORKER_PROBE_WASM").expect("WASMNEST_WORKER_PROBE_WASM");
    let cases = std::env::var("WASMNEST_WORKER_PROBE_CASES").expect("WASMNEST_WORKER_PROBE_CASES");
    let repeats: usize = std::env::var("WASMNEST_WORKER_PROBE_REPEATS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3);
    let probe = std::fs::read(&wasm_path).expect("read probe worker wasm");
    let ping_baseline = {
        let mut h = harness(vec![], &[], true);
        let started = Instant::now();
        h.invoke("ping", serde_json::json!({}));
        started.elapsed()
    };

    println!(
        "worker wasm: {wasm_path} ({} bytes); ping baseline {:.3} ms",
        probe.len(),
        ping_baseline.as_secs_f64() * 1000.0
    );
    println!(
        "| case | rep | state | wall_ms | first_ping_ms | max_ping_ms | pings | fuel_M | peak_MiB | out_bytes | symbols |"
    );
    for case in cases.split(';').filter(|case| !case.trim().is_empty()) {
        let (name, path) = case
            .split_once('=')
            .expect("case must be <fileName>=<source path>");
        let source = std::fs::read_to_string(path).expect("read probe source");
        let input = serde_json::json!({ "filePath": name, "source": source }).to_string();
        let mut h = harness(
            vec![decl("probe", "probe.wasm", None)],
            &[("probe.wasm", probe.clone())],
            true,
        );

        for rep in 0..repeats {
            let fuel_before = h.workers.snapshot().fuel_consumed_total;
            let submitted = Instant::now();
            let job_id = h.submit("probe", &input).expect("submit");
            // job 运行期间探主插件：提交后立刻探一次，之后约每 2ms 探一次直到终态到达
            let mut pings: Vec<Duration> = Vec::new();
            let event = loop {
                let started = Instant::now();
                h.invoke("ping", serde_json::json!({}));
                pings.push(started.elapsed());
                h.pump();
                if let Some(index) = h.arrived.iter().position(|event| event["jobId"] == job_id) {
                    break h.arrived.remove(index);
                }
                assert!(
                    submitted.elapsed() < Duration::from_secs(120),
                    "探针 job 超时未结束: {name}"
                );
                std::thread::sleep(Duration::from_millis(2));
            };
            let wall = submitted.elapsed();
            let stats = h.workers.snapshot();
            let output = event["output"].as_str().unwrap_or("");
            let symbols = serde_json::from_str::<serde_json::Value>(output)
                .map(|outline| outline["symbols"].as_array().map(Vec::len).unwrap_or(0))
                .unwrap_or(0);
            let ms = |duration: Duration| duration.as_secs_f64() * 1000.0;
            println!(
                "| {name} | {rep} | {} | {:.1} | {:.3} | {:.3} | {} | {:.1} | {:.2} | {} | {symbols} |",
                event["state"].as_str().unwrap_or("?"),
                ms(wall),
                ms(pings[0]),
                ms(pings.iter().copied().max().unwrap_or_default()),
                pings.len(),
                (stats.fuel_consumed_total - fuel_before) as f64 / 1_000_000.0,
                stats.memory_peak_bytes_max as f64 / 1_048_576.0,
                output.len(),
            );
            assert_eq!(
                event["state"], "succeeded",
                "探针用例必须成功，否则数字无意义: {event}"
            );
        }
    }
}

// ==================== 预热 ====================

/// 调度器备忘里是否已有该产物的编译结果
fn compiled_contains(workers: &WorkerScheduler, path: &std::path::Path) -> bool {
    workers
        .inner
        .compiled
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(path)
}

/// 等预热把产物编译进备忘（预热在后台线程，无法同步等待）
fn wait_compiled(workers: &WorkerScheduler, path: &std::path::Path, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !compiled_contains(workers, path) {
        assert!(
            Instant::now() < deadline,
            "{what}（等待 {} 超时）",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// 预热把声明产物先编译进备忘：首次 submit 因此只是缓存命中
///
/// 不测墙钟：130–150 ms 就是编译本身，缓存已就位即该项成本在 submit 之前付掉，
/// 用「备忘命中 + 计数为零」钉住比时间断言稳定（CI 上计时噪声远大于该阈值）。
#[test]
fn prewarm_compiles_declared_worker_before_first_submit() {
    let mut h = harness(
        vec![decl(ECHO_WORKER, GUEST_FILE, None)],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );
    let wasm = h._dir.path().join("worker").join(GUEST_FILE);
    assert!(
        !compiled_contains(&h.workers, &wasm),
        "前置：装配完成时调度器还没编译过任何产物"
    );

    h.workers.prewarm(PID);
    wait_compiled(&h.workers, &wasm, "预热未把声明产物编译进备忘");

    let stats = h.workers.snapshot();
    assert_eq!(
        (stats.submitted, stats.running, stats.waiting),
        (0, 0, 0),
        "预热不是 job：不得计入受理、不得占并发位（当前 {stats:?}）"
    );

    let job_id = h
        .submit(ECHO_WORKER, r#"{"op":"echo","text":"prewarmed"}"#)
        .expect("预热不得破坏提交路径");
    let event = h.wait_event(&job_id);
    assert_eq!(event["state"], "succeeded");
}

/// 预热失败只降级：缺文件的声明不落编译结果，有效声明照常预热，后续 submit 不变
#[test]
fn prewarm_failure_degrades_to_lazy_compile() {
    let mut h = harness(
        vec![
            decl(ECHO_WORKER, GUEST_FILE, None),
            decl("broken-worker", "absent.wasm", None),
        ],
        &[(GUEST_FILE, guest_bytes())],
        true,
    );
    let ok_wasm = h._dir.path().join("worker").join(GUEST_FILE);
    let bad_wasm = h._dir.path().join("worker").join("absent.wasm");

    h.workers.prewarm(PID);
    wait_compiled(&h.workers, &ok_wasm, "有效声明应被预热编译");
    assert!(
        !compiled_contains(&h.workers, &bad_wasm),
        "读不到文件的声明不得留下编译结果（否则等于把失败缓存成成功）"
    );

    let job_id = h
        .submit(
            ECHO_WORKER,
            r#"{"op":"echo","text":"after failed prewarm"}"#,
        )
        .expect("预热失败不得影响后续 submit");
    assert_eq!(h.wait_event(&job_id)["state"], "succeeded");
}
