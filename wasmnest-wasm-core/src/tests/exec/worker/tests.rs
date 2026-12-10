//! worker 调度器用例
//!
//! 两层：受理判据（本文件，零受理、不起 job 线程）+ 夹具端到端（`e2e`：真实
//! wasmtime + 真实 job 线程 + 自持夹具产物）。

use super::*;
use crate::test_support::setup_wasm_runtime;

// e2e 用 `runtime::fixture_target`（夹具构建器，桌面装配面）与 `ResourceOverrides`
// 的夹具路径，故按 `desktop-assembly` 门控；纯移动面只跑本文件的受理判据。
#[cfg(all(test, feature = "desktop-assembly"))]
#[path = "tests/e2e.rs"]
mod e2e;

/// 一条最小的 worker 声明（可选资源覆盖；不校验摘要）
pub(super) fn decl(
    name: &str,
    file: &str,
    resource_overrides: Option<crate::config::ResourceOverrides>,
) -> WorkerDecl {
    WorkerDecl {
        name: name.to_string(),
        file: file.to_string(),
        wasm_hash: String::new(),
        resource_overrides,
    }
}

/// 受理前的同步拒绝：worker 名未声明（插件没登记 / 名字不存在 / 声明已撤销）、
/// 输入超限。三类都在起线程之前发生，被拒的提交不进任何计数
#[test]
fn submit_rejects_undeclared_and_oversized_before_starting_any_job() {
    let (runtime, host_ctx) = setup_wasm_runtime();
    let workers = runtime.workers();
    let host: Arc<dyn HostPorts> = host_ctx.clone();

    let request = |plugin_id: &'static str, worker: &'static str, input: String| WorkerRequest {
        plugin_id,
        worker,
        input,
        host: host.clone(),
    };

    // 插件没有登记任何 worker 声明
    let undeclared = workers
        .submit(request("p.reject", "w", "{}".to_string()))
        .expect_err("未登记声明的插件必须被拒");
    assert!(
        undeclared.contains("未声明") && undeclared.contains("p.reject"),
        "错误必须点名插件与原因，got: {undeclared}"
    );

    workers.declare(
        "p.reject",
        WorkerSet::new(std::env::temp_dir(), vec![decl("w", "w.wasm", None)]),
    );

    // 插件有声明，但没有这个名字
    let unknown = workers
        .submit(request("p.reject", "nope", "{}".to_string()))
        .expect_err("未声明的 worker 名必须被拒");
    assert!(
        unknown.contains("没有该名") && unknown.contains("nope"),
        "错误必须点名 worker 与原因，got: {unknown}"
    );

    // 上限之外一个字节即拒
    let oversized = workers
        .submit(request(
            "p.reject",
            "w",
            "x".repeat(PLUGIN_WORKER_INPUT_MAX_BYTES + 1),
        ))
        .expect_err("超限输入必须被拒");
    assert!(
        oversized.contains("输入超限"),
        "错误必须说明输入超限，got: {oversized}"
    );

    // 声明撤销后再提交
    workers.forget("p.reject");
    let revoked = workers
        .submit(request("p.reject", "w", "{}".to_string()))
        .expect_err("撤销声明后必须被拒");
    assert!(
        revoked.contains("未声明"),
        "撤销声明后提交必须显性失败，got: {revoked}"
    );

    let stats = workers.snapshot();
    assert_eq!(stats.submitted, 0, "被拒的提交不得计入受理数");
    assert_eq!(stats.rejected_queue_full, 0, "输入超限不是队列满");
    assert_eq!(
        (stats.running, stats.waiting),
        (0, 0),
        "被拒的提交不得留下在途 job"
    );
}

/// 轻量无头上下文（内存仓储 + fail-visible 私有库工厂；不建 WasmRuntime）
fn headless_ctx() -> std::sync::Arc<crate::host_api::context::WasmHostContext> {
    use std::sync::Arc;
    let parts = crate::host_api::tests::memory_parts();
    let fs_auth = Arc::new(crate::security::fs_auth::FsAuthChecker::new(
        parts.storage.clone(),
        None,
        Vec::new(),
    ));
    Arc::new(crate::host_api::context::WasmHostContext::new_headless(
        parts,
        fs_auth,
        Arc::new(crate::bus::MessageBus::new()),
        Arc::new(|_, _| {}),
    ))
}

/// 宿主上下文缺省不带 worker 调度器：`host-worker` 入口因此显性报错，
/// 而不是静默空转（注入是宿主装配点的两阶段动作）
#[test]
fn fresh_host_context_carries_no_worker_scheduler() {
    let host_ctx = headless_ctx();
    assert!(
        host_ctx.worker_scheduler().is_none(),
        "未注入调度器的宿主上下文不得凭空出现调度器"
    );
}
