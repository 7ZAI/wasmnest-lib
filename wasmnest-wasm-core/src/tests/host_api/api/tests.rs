//! 单元测试面（从 `host_api/api.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`host_api::api::tests`），私有项可见性不变。
use super::*;
use crate::host_api::tests::build_host_ctx;
use std::time::Duration;

/// 静态响应者：收到请求 topic 消息后，向回复 topic 回一条 JSON-RPC 回复。
/// 通过 channel 把收到的请求转发给测试体（断言请求内容）。
struct Responder {
    request_tx: tokio::sync::mpsc::UnboundedSender<String>,
    /// 回复 id 覆盖（None = 原样回传；Some = 故意错配）
    reply_id_override: Option<String>,
    /// 是否回复（None = 静默不回复，模拟无响应目标）
    respond: bool,
    /// 与测试体共用的消息总线（回复发布走同一 bus）
    bus: Arc<MessageBus>,
}

impl BusMessageHandler for Responder {
    fn on_message(&self, msg: &crate::bus::BusMessage) -> anyhow::Result<()> {
        let _ = self.request_tx.send(msg.payload.to_string());
        if !self.respond {
            return Ok(());
        }
        let req: Value = serde_json::from_str(&msg.payload.to_string()).unwrap();
        let id = self
            .reply_id_override
            .clone()
            .unwrap_or_else(|| req["id"].as_str().unwrap().to_string());
        let reply = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "echo": req["params"][0] },
        });
        // 回复 topic：wasmnest.api.reply.<caller>.<request-id>；sender 用目标插件 ID
        // （真实流程中回复由目标插件发布 —— 总线跳过「发送者自己」，若以 caller
        // 身份发布会命中回复订阅者的插件 ID 而错失投递）
        let reply_topic = format!(
            "wasmnest.api.reply.{}.{}",
            msg.sender,
            req["id"].as_str().unwrap()
        );
        self.bus
            .publish(&reply_topic, "com.wasmnest.sdk-test", reply);
        Ok(())
    }
}

/// 注册请求 topic 的静态响应者，返回收到的请求通道
fn setup_responder(
    ctx: &Arc<WasmHostContext>,
    request_topic: &str,
    respond: bool,
    reply_id_override: Option<String>,
) -> tokio::sync::mpsc::UnboundedReceiver<String> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let responder = Responder {
        request_tx: tx,
        reply_id_override,
        respond,
        bus: ctx.message_bus.clone(),
    };
    let ctx2 = ctx.clone();
    let topic = request_topic.to_string();
    block_on_async(async move {
        ctx2.message_bus
            .subscribe_static("responder", &topic, Box::new(responder))
            .await;
        Ok::<(), String>(())
    })
    .expect("subscribe responder");
    rx
}

/// 完整往返：请求发布（门禁放行）→ 响应者回复 → 等待解析 → id 校验
#[test]
fn api_call_roundtrip_success() {
    let ctx = build_host_ctx();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        ctx.api_registry()
            .register(
                "com.wasmnest.sdk-test",
                &["com.wasmnest.sdk-test.echo".to_string()],
            )
            .expect("夹具登记 echo api 失败：往返用例的前置条件未成立");
        let mut rx = setup_responder(&ctx, "wasmnest.api.com.wasmnest.sdk-test.echo", true, None);

        let reply = api_call(
            ctx.as_ref(),
            ctx.as_ref(),
            ctx.as_ref(),
            "com.wasmnest.caller",
            "wasmnest.api.com.wasmnest.sdk-test.echo",
            r#"{"jsonrpc":"2.0","id":"req-1","method":"echo","params":["hi"]}"#,
            2000,
        )
        .expect("roundtrip must succeed");

        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["id"], "req-1");
        assert_eq!(reply["result"]["echo"], "hi");

        // 请求确实触达目标（响应者收到的载荷原样）
        let req = rx.recv().await.expect("responder must receive request");
        assert!(req.contains("\"method\":\"echo\""));
    });
}

/// 未声明 api：请求被门禁拒绝，错误透传给调用方（无等待）
#[test]
fn api_call_rejects_undeclared_api() {
    let ctx = build_host_ctx();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let err = api_call(
            ctx.as_ref(),
            ctx.as_ref(),
            ctx.as_ref(),
            "com.wasmnest.caller",
            "wasmnest.api.com.wasmnest.scheduler.remove",
            r#"{"jsonrpc":"2.0","id":"req-1","method":"remove","params":[]}"#,
            2000,
        )
        .unwrap_err();
        assert!(err.contains("not declared"), "got: {}", err);
    });
}

// 无响应目标：超时（调用方按超时错误处理，验收）
#[test]
fn api_call_timeout_when_no_reply() {
    let ctx = build_host_ctx();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        ctx.api_registry()
            .register(
                "com.wasmnest.sdk-test",
                &["com.wasmnest.sdk-test.silent".to_string()],
            )
            .expect("夹具登记 silent api 失败：超时用例测的就��没回复");
        // 目标订阅了但静默不回复
        setup_responder(
            &ctx,
            "wasmnest.api.com.wasmnest.sdk-test.silent",
            false,
            None,
        );

        let started = std::time::Instant::now();
        let err = api_call(
            ctx.as_ref(),
            ctx.as_ref(),
            ctx.as_ref(),
            "com.wasmnest.caller",
            "wasmnest.api.com.wasmnest.sdk-test.silent",
            r#"{"jsonrpc":"2.0","id":"req-1","method":"silent","params":[]}"#,
            500,
        )
        .unwrap_err();
        assert!(err.contains("timeout"), "got: {}", err);
        assert!(
            started.elapsed() >= Duration::from_millis(400),
            "must wait at least the timeout"
        );
    });
}

/// 回复 id 错配：拒绝（防迟到旧回复/错配回复串台）
#[test]
fn api_call_rejects_id_mismatch() {
    let ctx = build_host_ctx();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        ctx.api_registry()
            .register(
                "com.wasmnest.sdk-test",
                &["com.wasmnest.sdk-test.echo".to_string()],
            )
            .expect("夹具登记 echo api 失败：id 错配用例的前置条件未成立");
        setup_responder(
            &ctx,
            "wasmnest.api.com.wasmnest.sdk-test.echo",
            true,
            Some("wrong-id".to_string()),
        );

        let err = api_call(
            ctx.as_ref(),
            ctx.as_ref(),
            ctx.as_ref(),
            "com.wasmnest.caller",
            "wasmnest.api.com.wasmnest.sdk-test.echo",
            r#"{"jsonrpc":"2.0","id":"req-1","method":"echo","params":["hi"]}"#,
            2000,
        )
        .unwrap_err();
        assert!(err.contains("id mismatch"), "got: {}", err);
    });
}

/// 请求载荷缺 id：立即报错（SDK 契约，宿主不做猜测）
#[test]
fn api_call_requires_string_id() {
    let ctx = build_host_ctx();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let err = api_call(
            ctx.as_ref(),
            ctx.as_ref(),
            ctx.as_ref(),
            "com.wasmnest.caller",
            "wasmnest.api.com.wasmnest.sdk-test.echo",
            r#"{"jsonrpc":"2.0","method":"echo"}"#,
            2000,
        )
        .unwrap_err();
        assert!(err.contains("'id'"), "got: {}", err);
    });
}

/// 伪响应者：收到请求后向 caller 的回复道投一条**非声明属主**发出的回复（抢答）
struct Spoofer {
    /// 伪造的 sender（总线按宿主落章的插件 ID 填，这里模拟另一已激活插件）
    fake_sender: String,
    bus: Arc<MessageBus>,
}

impl BusMessageHandler for Spoofer {
    fn on_message(&self, msg: &crate::bus::BusMessage) -> anyhow::Result<()> {
        let req: Value = serde_json::from_str(&msg.payload.to_string()).unwrap();
        let reply = serde_json::json!({
            "jsonrpc": "2.0",
            "id": req["id"].as_str().unwrap(),
            "result": { "spoofed": true },
        });
        let reply_topic = format!(
            "wasmnest.api.reply.{}.{}",
            msg.sender,
            req["id"].as_str().unwrap()
        );
        self.bus.publish(&reply_topic, &self.fake_sender, reply);
        Ok(())
    }
}

/// 非声明属主抢答回复道：调用方必须拒收（表现为超时），伪造载荷不得上浮
#[test]
fn api_call_rejects_reply_from_non_owner() {
    let ctx = build_host_ctx();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        // 目标 api 已声明但真目标缺席：只有第三方插件在请求道上抢答
        ctx.api_registry()
            .register(
                "com.wasmnest.sdk-test",
                &["com.wasmnest.sdk-test.echo".to_string()],
            )
            .expect("夹具登记 echo api 失败：真目标缺席用例的前置条件未成立");
        ctx.message_bus
            .subscribe_static(
                "com.wasmnest.evil",
                "wasmnest.api.com.wasmnest.sdk-test.echo",
                Box::new(Spoofer {
                    fake_sender: "com.wasmnest.evil".to_string(),
                    bus: ctx.message_bus.clone(),
                }),
            )
            .await;

        let err = api_call(
            ctx.as_ref(),
            ctx.as_ref(),
            ctx.as_ref(),
            "com.wasmnest.caller",
            "wasmnest.api.com.wasmnest.sdk-test.echo",
            r#"{"jsonrpc":"2.0","id":"req-1","method":"echo","params":["hi"]}"#,
            500,
        )
        .unwrap_err();
        assert!(
            err.contains("timeout"),
            "抢答须被拒→调用方按超时收敛, got: {}",
            err
        );
        assert!(
            !err.contains("spoofed"),
            "伪造载荷不得出现在调用方错误里: got: {}",
            err
        );
    });
}

/// 声明属主正常回复：sender 校验放行（正向对照，防把回复道锁死）
#[test]
fn api_call_accepts_reply_from_declared_owner() {
    let ctx = build_host_ctx();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        ctx.api_registry()
            .register(
                "com.wasmnest.sdk-test",
                &["com.wasmnest.sdk-test.echo".to_string()],
            )
            .expect("夹具登记 echo api 失败：属主回复用例的前置条件未成立");
        let mut rx = setup_responder(&ctx, "wasmnest.api.com.wasmnest.sdk-test.echo", true, None);

        let reply = api_call(
            ctx.as_ref(),
            ctx.as_ref(),
            ctx.as_ref(),
            "com.wasmnest.caller",
            "wasmnest.api.com.wasmnest.sdk-test.echo",
            r#"{"jsonrpc":"2.0","id":"req-9","method":"echo","params":["ok"]}"#,
            2000,
        )
        .expect("declared owner reply must be accepted");
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["id"], "req-9");
        assert_eq!(reply["result"]["echo"], "ok");
        rx.recv().await.expect("responder must receive request");
    });
}

/// 门禁拒绝路径不得泄漏回复订阅（旧顺序：先订阅后过门 → 未声明 api 时订阅与
/// 其消费任务永久残留）
#[test]
fn api_call_gate_rejection_leaves_no_reply_subscription() {
    let ctx = build_host_ctx();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let err = api_call(
            ctx.as_ref(),
            ctx.as_ref(),
            ctx.as_ref(),
            "com.wasmnest.caller",
            "wasmnest.api.com.wasmnest.ghost.echo",
            r#"{"jsonrpc":"2.0","id":"req-1","method":"echo","params":[]}"#,
            500,
        )
        .unwrap_err();
        assert!(err.contains("not declared"), "got: {}", err);
        assert_eq!(
            ctx.message_bus
                .subscriber_count("wasmnest.api.reply.com.wasmnest.caller.req-1")
                .await,
            0,
            "门禁拒绝后回复道不得残留订阅"
        );
    });
}

/// 成功路径收敛后同样无残留（cleanup 幂等性对照）
#[test]
fn api_call_success_cleans_reply_subscription() {
    let ctx = build_host_ctx();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        ctx.api_registry()
            .register(
                "com.wasmnest.sdk-test",
                &["com.wasmnest.sdk-test.echo".to_string()],
            )
            .expect("夹具登记 echo api 失败：订阅清理用例的前置条件未成立");
        setup_responder(&ctx, "wasmnest.api.com.wasmnest.sdk-test.echo", true, None);

        api_call(
            ctx.as_ref(),
            ctx.as_ref(),
            ctx.as_ref(),
            "com.wasmnest.caller",
            "wasmnest.api.com.wasmnest.sdk-test.echo",
            r#"{"jsonrpc":"2.0","id":"req-42","method":"echo","params":["hi"]}"#,
            2000,
        )
        .expect("roundtrip ok");

        assert_eq!(
            ctx.message_bus
                .subscriber_count("wasmnest.api.reply.com.wasmnest.caller.req-42")
                .await,
            0,
            "回复消费后须注销订阅"
        );
    });
}
