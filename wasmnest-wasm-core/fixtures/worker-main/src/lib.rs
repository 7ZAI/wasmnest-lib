//! worker 调度器端到端夹具的主插件侧（wasm32-wasip3 目标，能力仓自持夹具）
//!
//! 导入 `host-worker`（经宿主提交 / 取消 job）、导出可选导出 `events-worker`
//! （接收 job 终态）。命令面只做薄转发，事件按到达序攒在进程内，由用例取走：
//!
//! | 命令 | 参数 | 行为 |
//! | --- | --- | --- |
//! | `worker.submit` | `{"worker": 名, "input": <字符串>}` | 经宿主提交一个 job，回 `{"jobId": ...}` |
//! | `worker.cancel` | `{"jobId": ...}` | 经宿主取消一个 job |
//! | `worker.events` | 无 | 取走并清空已收到的终态事件，回 `{"events": [...]}` |
//! | `sleep` | `{"ms": ...}` | 忙等（用例靠它把本实例的调用面占住） |
//! | `ping` | 无 | 回 `{"pong": true}`（实例仍可用的探针） |
//!
//! 绑定面是能力仓契约真源 `wit/core.wit` 的 `world core` + 夹具自带的 test-only
//! world（`wit/worker-fixture.wit`），不需要任何端 cap 与端 SDK。

wit_bindgen::generate!({
    // 契约真源 + test-only world：先加载 crate `wit/`（core.wit 契约真源），再加载
    // 夹具 `wit/`（`worker-fixture` = core + 可选导出 events-worker）。world 与
    // import 接口分属两个 package ⇒ 按 wit-bindgen 要求给 import 面 `with: generate`
    // （绑定名仍是 `wasmnest:plugin/...`，与生产契约逐字一致）。
    path: ["../../wit", "wit"],
    world: "wasmnest:fixture-worker/worker-fixture",
    with: {
        "wasmnest:plugin/host-storage@0.1.0": generate,
        "wasmnest:plugin/host-events@0.1.0": generate,
        "wasmnest:plugin/host-bus@0.1.0": generate,
        "wasmnest:plugin/host-platform@0.1.0": generate,
        "wasmnest:plugin/host-fs@0.1.0": generate,
        "wasmnest:plugin/host-log@0.1.0": generate,
        "wasmnest:plugin/host-config@0.1.0": generate,
        "wasmnest:plugin/host-plugin-database@0.1.0": generate,
        "wasmnest:plugin/host-metrics@0.1.0": generate,
        "wasmnest:plugin/host-worker@0.1.0": generate,
    },
});

use std::sync::Mutex;
use std::time::{Duration, Instant};

use exports::wasmnest::plugin::{
    command::Guest as CommandGuest, events_worker::Guest as EventsWorkerGuest,
    lifecycle::Guest as LifecycleGuest, manifest::Guest as ManifestGuest,
};
use wasmnest::plugin::host_worker;

/// 已收到的 worker 终态事件（原始 JSON 字符串，按到达序）
static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// 主插件夹具（无状态：终态事件攒在进程内，由 `worker.events` 取走）
struct WorkerMainPlugin;

impl EventsWorkerGuest for WorkerMainPlugin {
    fn on_worker_event(event: String) {
        EVENTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }
}

impl CommandGuest for WorkerMainPlugin {
    /// 宿主 `invoke_command` 的 JSON 字符串契约（与 SDK `wasm_entry!` 同形）：
    /// 成功回结果 JSON，失败回 `{"error": "..."}`（宿主据此解析错误）
    fn invoke(name: String, args_json: String) -> String {
        let args: serde_json::Value =
            serde_json::from_str(&args_json).unwrap_or(serde_json::Value::Null);
        match dispatch(&name, &args) {
            Ok(value) => json_ok(value),
            Err(message) => json_error(&message),
        }
    }
}

/// 命令分派（`Result<Value, String>` 收口，错误经 `{"error": ...}` 上抛）
fn dispatch(name: &str, args: &serde_json::Value) -> Result<serde_json::Value, String> {
    match name {
        "worker.submit" => {
            let worker = args.get("worker").and_then(|v| v.as_str()).unwrap_or("");
            let input = args.get("input").and_then(|v| v.as_str()).unwrap_or("");
            let job_id = host_worker::submit(worker, input)?;
            Ok(serde_json::json!({ "jobId": job_id }))
        }
        "worker.cancel" => {
            let job_id = args.get("jobId").and_then(|v| v.as_str()).unwrap_or("");
            host_worker::cancel(job_id)?;
            Ok(serde_json::json!({ "ok": true }))
        }
        "worker.events" => {
            let events = std::mem::take(&mut *EVENTS.lock().unwrap_or_else(|e| e.into_inner()));
            Ok(serde_json::json!({ "events": events }))
        }
        "sleep" => {
            let ms = args.get("ms").and_then(|v| v.as_u64()).unwrap_or(100);
            let deadline = Instant::now() + Duration::from_millis(ms);
            while Instant::now() < deadline {
                std::hint::black_box(());
            }
            Ok(serde_json::json!({ "slept_ms": ms }))
        }
        "ping" => Ok(serde_json::json!({ "pong": true })),
        other => Err(format!("unknown command: {other}")),
    }
}

impl LifecycleGuest for WorkerMainPlugin {
    fn activate() -> Result<(), String> {
        Ok(())
    }

    fn deactivate() -> Result<(), String> {
        Ok(())
    }

    fn on_startup() -> Result<(), String> {
        Ok(())
    }

    fn on_shutdown() -> Result<(), String> {
        Ok(())
    }
}

impl ManifestGuest for WorkerMainPlugin {
    fn get() -> String {
        serde_json::json!({ "id": "com.wasmnest.worker-fixture" }).to_string()
    }
}

/// 成功结果序列化（`serde_json::to_string` 对 JSON 值不会失败，失败退化为 error 形状）
fn json_ok(value: serde_json::Value) -> String {
    serde_json::to_string(&value).unwrap_or_else(|e| json_error(&format!("serialize result: {e}")))
}

/// 失败结果（`{"error": ...}` 形状）
fn json_error(message: &str) -> String {
    serde_json::json!({ "error": message }).to_string()
}

export!(WorkerMainPlugin);
