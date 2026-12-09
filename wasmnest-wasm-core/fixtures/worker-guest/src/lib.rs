//! worker 夹具（wasm32-wasip3，`world worker-guest`）——worker 调度器的被测载体
//!
//! 绑定能力仓契约真源 `wit/worker.wit`（零宿主 import，仅 WASI 内建）。输入是
//! JSON 字符串，`op` 选择行为；返回值恒为 JSON 字符串（宿主不解释其内容）。
//! 目标 triple 是 **wasip3**（契约目标 WASI 0.3）：宿主 worker linker 只装 p3 面，
//! 本夹具因此按 `wasm32-wasip3` + pinned nightly 构建（见
//! `manager::runtime::fixture_target::build_wasip3_fixture`）。
//!
//! | `op` | 行为 |
//! | --- | --- |
//! | `echo` | 原样回显 `text` |
//! | `upper` | `text` 转大写 |
//! | `wasi-clock` | 读一次 WASI 时钟（证明 worker linker 确实挂了 WASI） |
//! | `spin` | 忙等 `ms` 毫秒（用例靠它把 job 钉在运行态） |
//! | `burn` | 空转 `iters` 次（燃料耗尽用例：配小的燃料覆盖） |
//! | `alloc` | 分配 `mb` MiB（内存上限用例：配小的内存覆盖） |
//! | `recurse` | 无界递归（栈溢出用例） |
//! | `panic` | panic（trap 用例） |
//! | `big-output` | 返回 `n` 字节的填充串（输出超限用例） |

wit_bindgen::generate!({
    // 契约真源：本 crate 的 `wit/worker.wit`（夹具目录上溯两级即 crate 根）
    path: "../../wit/worker.wit",
    world: "worker-guest",
});

use exports::wasmnest::plugin::worker::Guest;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// worker 夹具（无状态）
struct WorkerGuest;

impl Guest for WorkerGuest {
    fn run(input: String) -> String {
        let req: serde_json::Value =
            serde_json::from_str(&input).unwrap_or(serde_json::Value::Null);
        let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
        match dispatch(op, &req) {
            Ok(value) => json_ok(value),
            Err(message) => json_error(&message),
        }
    }
}

/// 行为分派（`Result<String, String>` 收口，错误经 `{"error": ...}` 上抛）
fn dispatch(op: &str, req: &serde_json::Value) -> Result<serde_json::Value, String> {
    let text = || req.get("text").and_then(|v| v.as_str()).unwrap_or("");
    match op {
        "echo" => Ok(serde_json::json!({ "echo": text() })),
        "upper" => Ok(serde_json::json!({ "text": text().to_uppercase() })),
        "wasi-clock" => {
            // 两个时钟各读一次：任一 WASI 时钟接口没挂上，这里就会 trap
            let since_epoch_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            let _ = Instant::now();
            Ok(serde_json::json!({ "wasi": true, "since_epoch_secs": since_epoch_secs }))
        }
        "spin" => {
            let ms = req.get("ms").and_then(|v| v.as_u64()).unwrap_or(100);
            let deadline = Instant::now() + Duration::from_millis(ms);
            while Instant::now() < deadline {
                std::hint::black_box(());
            }
            Ok(serde_json::json!({ "spun_ms": ms }))
        }
        "burn" => {
            let iters = req.get("iters").and_then(|v| v.as_u64()).unwrap_or(1_000_000);
            let mut acc: u64 = 0;
            for i in 0..iters {
                acc = acc.wrapping_add(std::hint::black_box(i));
            }
            Ok(serde_json::json!({ "acc": acc }))
        }
        "alloc" => {
            let mb = req.get("mb").and_then(|v| v.as_u64()).unwrap_or(1);
            let bytes = vec![0xABu8; (mb as usize) * 1024 * 1024];
            // 触碰每个页，防分配被优化掉；结果带回宿主侧便于断言
            let checksum: u64 = bytes.iter().step_by(4096).map(|&b| u64::from(b)).sum();
            Ok(serde_json::json!({ "allocated_mb": mb, "checksum": checksum }))
        }
        "recurse" => {
            fn deepen(remaining: u64) -> u64 {
                if remaining == 0 {
                    return 0;
                }
                // `black_box` 挡住编译器把递归改写成循环：每一层都必须真实压栈
                let inner = deepen(std::hint::black_box(remaining - 1));
                std::hint::black_box(inner).wrapping_add(1)
            }
            Ok(serde_json::json!({ "depth": deepen(u64::MAX) }))
        }
        "panic" => panic!("worker-boom"),
        "big-output" => {
            let n = req.get("n").and_then(|v| v.as_u64()).unwrap_or(10);
            Ok(serde_json::json!({ "text": "x".repeat(n as usize) }))
        }
        other => Err(format!("unknown op: {other}")),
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

export!(WorkerGuest);
