//! worker 终态事件在桌面装配面的投递（真实 `PluginHost`，两调用模型）
//!
//! 与 `manager::worker::tests::e2e`（内核直驱，`PluginServices` 用替身）的分工：本文件
//! 走**真实的** `PluginHost`——`host-worker` 入口 → 调度器 → job 线程 →
//! `PluginHost::dispatch_worker_event` → 统一 guest 调用门面（`mutex` / `event-loop`
//! 两模型）→ 可选导出 `events-worker#on-worker-event` → 夹具攒起来。
//! 背压门面本身「队列满则等待」的判据在 `owner` 模块自己的用例里。

use super::scaffold::*;
use super::*;
use crate::manager::runtime::fixture_target::build_wasip3_fixture;
use crate::manager::worker::WorkerSet;
use crate::manifest::WorkerDecl;
use crate::permission::PERMISSION_WORKER_RUN;
use crate::system::constants::PLUGIN_WORKER_MAX_CONCURRENT_PER_PLUGIN;

/// 主插件夹具的插件 ID（权限按它授予）
const PID: &str = "com.wasmnest.worker-fixture";
const WORKER: &str = "echo-worker";
const SPIN_WORKER: &str = "spin-worker";
/// 插件包 `worker/` 目录下的文件名
const WORKER_FILE: &str = "guest.wasm";

/// 把主插件夹具装进无头宿主：实例按给定调用模型装配，worker 声明落在一个临时
/// 插件包里；宿主服务是 `PluginHost` 自己（与生产装配同构）
async fn install_worker_fixture(host: &PluginHost, model: CallModel) -> tempfile::TempDir {
    host.permission
        .grant_permissions(PID, &[PERMISSION_WORKER_RUN.to_string()]);
    host.wasm_host_ctx()
        .set_services(Arc::new(host.clone()))
        .await;

    let dir = tempfile::tempdir().expect("plugin dir");
    std::fs::create_dir_all(dir.path().join("worker")).expect("create worker dir");
    std::fs::write(
        dir.path().join("worker").join(WORKER_FILE),
        build_wasip3_fixture("worker-guest", "wasmnest_fixture_worker_guest"),
    )
    .expect("write worker wasm");
    host.wasm_runtime.workers().declare(
        PID,
        WorkerSet::new(
            dir.path(),
            vec![
                WorkerDecl {
                    name: WORKER.to_string(),
                    file: WORKER_FILE.to_string(),
                    wasm_hash: String::new(),
                    resource_overrides: None,
                },
                WorkerDecl {
                    name: SPIN_WORKER.to_string(),
                    file: WORKER_FILE.to_string(),
                    wasm_hash: String::new(),
                    resource_overrides: None,
                },
            ],
        ),
    );

    let main = build_wasip3_fixture("worker-main", "wasmnest_fixture_worker_main");
    let component = host
        .wasm_runtime
        .compile_component(&main)
        .expect("compile worker-main fixture");
    let plugin = host
        .wasm_runtime
        .instantiate_component(&component, PID, host.wasm_host_ctx().clone(), &[], None)
        .expect("instantiate worker-main fixture");
    host.install_instance(PID, plugin, model).await;
    dir
}

/// 轮询主插件夹具，直到攒到指定 job 的终态事件（其余事件留在缓冲里）
async fn wait_for_event(host: &PluginHost, job_id: &str) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let drained = host
            .invoke_wasm_command(PID, "worker.events", json!({}))
            .await
            .expect("drain worker events");
        for raw in drained["events"].as_array().cloned().unwrap_or_default() {
            let event: Value = serde_json::from_str(raw.as_str().unwrap_or_default())
                .expect("worker event is JSON");
            if event["jobId"] == job_id {
                return event;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "等待 worker 终态事件超时: job {job_id}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// 等待一组 job 的终态事件，保留所有到达事件（不因匹配单个 job 丢弃其它）
async fn wait_for_events(host: &PluginHost, wanted: &[String]) -> Vec<Value> {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut collected = Vec::new();
    loop {
        let drained = host
            .invoke_wasm_command(PID, "worker.events", json!({}))
            .await
            .expect("drain worker events");
        for raw in drained["events"].as_array().cloned().unwrap_or_default() {
            let event: Value = serde_json::from_str(raw.as_str().unwrap_or_default())
                .expect("worker event is JSON");
            collected.push(event);
        }
        if wanted
            .iter()
            .all(|id| collected.iter().any(|event| event["jobId"] == id.as_str()))
        {
            return collected;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "等待 worker 终态事件超时: wanted {wanted:?}, got {collected:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// 终态事件经真实 `PluginHost` 回到主插件：两种调用模型出口同构
#[tokio::test(flavor = "multi_thread")]
async fn terminal_event_reaches_the_plugin_in_both_call_models() {
    for model in [CallModel::Mutex, CallModel::EventLoop] {
        let host = setup_host().await;
        let _dir = install_worker_fixture(&host, model).await;

        let submitted = host
            .invoke_wasm_command(
                PID,
                "worker.submit",
                json!({ "worker": WORKER, "input": r#"{"op":"upper","text":"through the host"}"# }),
            )
            .await
            .expect("submit command");
        let job_id = submitted["jobId"].as_str().expect("jobId").to_string();

        let event = wait_for_event(&host, &job_id).await;
        assert_eq!(
            event["state"],
            "succeeded",
            "model {}: {event}",
            model.as_str()
        );
        assert!(
            event["output"]
                .as_str()
                .unwrap_or_default()
                .contains("THROUGH THE HOST"),
            "model {}: 输出必须原样回到主插件: {event}",
            model.as_str()
        );

        // 主插件实例在 job 之后照常服务
        let ping = host
            .invoke_wasm_command(PID, "ping", json!({}))
            .await
            .expect("ping command");
        assert_eq!(ping["pong"], true, "model {}", model.as_str());
    }
}

/// 停用撤销 worker 声明：之后主插件的提交被显性拒绝
#[tokio::test(flavor = "multi_thread")]
async fn submit_is_rejected_once_worker_declarations_are_revoked() {
    let host = setup_host().await;
    let _dir = install_worker_fixture(&host, CallModel::Mutex).await;
    // 装配面在插件停用时撤销声明；本用例直接调同一个入口
    host.wasm_runtime.workers().forget(PID);

    let rejected = host
        .invoke_wasm_command(
            PID,
            "worker.submit",
            json!({ "worker": WORKER, "input": r#"{"op":"echo","text":"late"}"# }),
        )
        .await
        .expect_err("撤销声明后提交必须失败");
    let message = rejected.to_string();
    assert!(
        message.contains("未声明"),
        "错误必须点名声明缺失，got: {message}"
    );
}
/// 排队中 job 的取消必须在 guest 调用栈外完成：真实宿主两模型下 `cancel` 立即返回，
/// 终态 `canceled` 仍经投递线程送达主插件（回归：投递若在 cancel 栈内同步执行，
/// 会与当前 guest 调用自等待）
#[tokio::test(flavor = "multi_thread")]
async fn canceling_a_queued_job_returns_and_delivers_canceled_in_both_call_models() {
    for model in [CallModel::Mutex, CallModel::EventLoop] {
        let host = setup_host().await;
        let _dir = install_worker_fixture(&host, model).await;

        // 占满单插件并发位，第 5 个 job 必然排队
        let mut running = Vec::new();
        for _ in 0..PLUGIN_WORKER_MAX_CONCURRENT_PER_PLUGIN {
            let submitted = host
                .invoke_wasm_command(
                    PID,
                    "worker.submit",
                    json!({
                        "worker": SPIN_WORKER,
                        "input": json!({ "op": "spin", "ms": 1000 }).to_string()
                    }),
                )
                .await
                .expect("submit spin job");
            running.push(submitted["jobId"].as_str().expect("jobId").to_string());
        }
        let queued = host
            .invoke_wasm_command(
                PID,
                "worker.submit",
                json!({
                    "worker": SPIN_WORKER,
                    "input": json!({ "op": "spin", "ms": 1000 }).to_string()
                }),
            )
            .await
            .expect("submit queued job");
        let queued_id = queued["jobId"].as_str().expect("jobId").to_string();
        let stats = host.wasm_runtime.workers().snapshot();
        assert!(
            stats.waiting >= 1,
            "model {}: job 必须处于排队: {stats:?}",
            model.as_str()
        );

        // 关键回归点：cancel 在 main plugin guest 调用栈内执行；不得等待投递
        tokio::time::timeout(
            Duration::from_secs(5),
            host.invoke_wasm_command(PID, "worker.cancel", json!({ "jobId": queued_id })),
        )
        .await
        .expect("cancel 不得阻塞在 guest 栈内")
        .expect("cancel 必须成功");

        // 清场：运行中的 job 取消后一起等终态，避免残留线程拖住 runtime 销毁
        for id in &running {
            let _ = host
                .invoke_wasm_command(PID, "worker.cancel", json!({ "jobId": id }))
                .await;
        }
        let mut wanted = vec![queued_id.clone()];
        wanted.extend(running.iter().cloned());
        let events = wait_for_events(&host, &wanted).await;
        let queued_event = events
            .iter()
            .find(|event| event["jobId"] == queued_id.as_str())
            .expect("queued job event must arrive");
        assert_eq!(
            queued_event["state"],
            "canceled",
            "model {}: {queued_event}",
            model.as_str()
        );
    }
}
