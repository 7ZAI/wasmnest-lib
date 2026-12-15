//! 单元测试面（从 `host_api/bus.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`host_api::bus::tests`），私有项可见性不变。
use super::*;
use crate::bus::BusMessage;
use crate::bus::{BusMessageHandler, MessageDispatcher};
use crate::host_api::tests::build_host_ctx;
use std::sync::Arc;
use tokio::sync::mpsc;

/// 无操作 dispatcher：publish 要求 dispatcher 已注入，静态订阅不实际使用它
struct NoopDispatcher;

impl MessageDispatcher for NoopDispatcher {
    fn dispatch_to_wasm(&self, _plugin_id: &str, _msg: &BusMessage) -> anyhow::Result<()> {
        Ok(())
    }

    fn is_activated(&self, _plugin_id: &str) -> bool {
        true
    }
}

/// 静态订阅者：把收到的消息转发到 mpsc 通道供断言
struct ChannelHandler(mpsc::UnboundedSender<BusMessage>);

impl BusMessageHandler for ChannelHandler {
    fn on_message(&self, msg: &BusMessage) -> anyhow::Result<()> {
        let _ = self.0.send(msg.clone());
        Ok(())
    }
}

/// 非法 JSON 载荷在触达消息总线前被拒绝（纯解析路径，无需 tokio 运行时）
#[test]
fn bus_publish_invalid_json_rejected() {
    let ctx = build_host_ctx();
    let err = bus_publish(ctx.as_ref(), ctx.as_ref(), "plugin-a", "topic", "not-json").unwrap_err();
    assert!(err.contains("invalid JSON payload"), "got: {}", err);
}

/// 合法载荷发布：静态订阅者收到完整消息（topic/sender/payload 原样）
#[tokio::test]
async fn bus_publish_delivers_to_subscriber() {
    let ctx = build_host_ctx();
    ctx.message_bus
        .set_dispatcher(Arc::new(NoopDispatcher))
        .await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    ctx.message_bus
        .subscribe_static("plugin-b", "greeting", Box::new(ChannelHandler(tx)))
        .await;

    bus_publish(
        ctx.as_ref(),
        ctx.as_ref(),
        "plugin-a",
        "greeting",
        r#"{"hello":"world"}"#,
    )
    .expect("publish ok");

    let msg = rx.recv().await.expect("subscriber must receive message");
    assert_eq!(msg.topic, "greeting");
    assert_eq!(msg.sender, "plugin-a");
    assert_eq!(msg.payload, serde_json::json!({ "hello": "world" }));
}

// ==================== 互调门禁 ====================

/// 已登记 api 的请求 topic：放行（门禁命中声明清单）
#[test]
fn gate_allows_declared_api() {
    let ctx = build_host_ctx();
    ctx.api_registry()
        .register(
            "com.wasmnest.scheduler",
            &["com.wasmnest.scheduler.add".to_string()],
        )
        .expect("夹具登记 add api 失败：门禁未布防则本用例失去意义");
    bus_publish(
        ctx.as_ref(),
        ctx.as_ref(),
        "plugin-a",
        "wasmnest.api.com.wasmnest.scheduler.add",
        r#"{"jsonrpc":"2.0"}"#,
    )
    .expect("declared api must pass gate");
}

/// 未登记 api 的请求 topic：拒绝 + 明确错误（「未声明 api 的调用被宿主拒绝」验收）
#[test]
fn gate_rejects_undeclared_api() {
    let ctx = build_host_ctx();
    let err = bus_publish(
        ctx.as_ref(),
        ctx.as_ref(),
        "plugin-a",
        "wasmnest.api.com.wasmnest.scheduler.remove",
        "{}",
    )
    .unwrap_err();
    assert!(err.contains("not declared"), "got: {}", err);
    assert!(
        err.contains("com.wasmnest.scheduler.remove"),
        "got: {}",
        err
    );
}

/// 停用注销后的 api：不再放行（未激活插件目标调用被拒）
#[test]
fn gate_rejects_after_unregister() {
    let ctx = build_host_ctx();
    ctx.api_registry()
        .register(
            "com.wasmnest.scheduler",
            &["com.wasmnest.scheduler.add".to_string()],
        )
        .expect("夹具登记 add api 失败：注销路径的前置条件未成立");
    ctx.api_registry().unregister("com.wasmnest.scheduler");
    let err = bus_publish(
        ctx.as_ref(),
        ctx.as_ref(),
        "plugin-a",
        "wasmnest.api.com.wasmnest.scheduler.add",
        "{}",
    )
    .unwrap_err();
    assert!(err.contains("not declared"), "got: {}", err);
}

/// 响应通道（`wasmnest.api.reply.`）：免门禁校验（回复的调用方即为目标）
#[test]
fn gate_allows_reply_topic() {
    let ctx = build_host_ctx();
    bus_publish(
        ctx.as_ref(),
        ctx.as_ref(),
        "com.wasmnest.scheduler",
        "wasmnest.api.reply.com.wasmnest.caller.req-1",
        r#"{"jsonrpc":"2.0","result":1}"#,
    )
    .expect("reply topic must bypass gate");
}

/// 普通广播 topic：不校验（向后兼容，filesrv:peer_changed 等既有约定不受影响）
#[test]
fn gate_ignores_regular_topics() {
    let ctx = build_host_ctx();
    bus_publish(
        ctx.as_ref(),
        ctx.as_ref(),
        "plugin-a",
        "filesrv:peer_changed",
        "{}",
    )
    .expect("regular topics must bypass gate");
}

/// 门禁只校验目标（层 1）：任意已激活插件声明的 api 均可调，不校验调用方身份
#[test]
fn gate_layer1_does_not_check_caller() {
    let ctx = build_host_ctx();
    ctx.api_registry()
        .register(
            "com.wasmnest.scheduler",
            &["com.wasmnest.scheduler.list".to_string()],
        )
        .expect("夹具登记 list api 失败：层 1 门禁用例失去目标声明");
    bus_publish(
        ctx.as_ref(),
        ctx.as_ref(),
        "any-plugin",
        "wasmnest.api.com.wasmnest.scheduler.list",
        "{}",
    )
    .expect("layer 1 gate checks target declaration only");
}

/// 总线语义：不投递给发送者自己（同一插件发布+订阅同一 topic）
#[tokio::test]
async fn bus_publish_skips_sender() {
    let ctx = build_host_ctx();
    ctx.message_bus
        .set_dispatcher(Arc::new(NoopDispatcher))
        .await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    ctx.message_bus
        .subscribe_static("plugin-a", "echo", Box::new(ChannelHandler(tx)))
        .await;

    bus_publish(ctx.as_ref(), ctx.as_ref(), "plugin-a", "echo", "{}").expect("publish ok");

    // 短等待后通道应仍为空：同 sender 订阅不投递
    match tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv()).await {
        Err(_) => {}
        Ok(Some(msg)) => panic!("sender must not receive own message, got: {:?}", msg),
        Ok(None) => panic!("channel closed unexpectedly"),
    }
}

/// 无 tokio 运行时上下文：订阅请求被拒绝（异步投递不可用，防静默丢弃）
#[test]
fn bus_subscribe_no_runtime_context_rejected() {
    let ctx = build_host_ctx();
    let err = bus_subscribe(ctx.as_ref(), "plugin-a", "topic").unwrap_err();
    assert_eq!(err, "bus error: no runtime context");
}

/// 无 tokio 运行时上下文：退订请求被拒绝（同上）
#[test]
fn bus_unsubscribe_no_runtime_context_rejected() {
    let ctx = build_host_ctx();
    let err = bus_unsubscribe(ctx.as_ref(), "plugin-a", "topic").unwrap_err();
    assert_eq!(err, "bus error: no runtime context");
}

/// 订阅/退订在运行时上下文内异步投递成功（spawn 不报错）
#[tokio::test]
async fn bus_subscribe_unsubscribe_inside_runtime_ok() {
    let ctx = build_host_ctx();
    bus_subscribe(ctx.as_ref(), "plugin-a", "topic").expect("subscribe ok");
    bus_unsubscribe(ctx.as_ref(), "plugin-a", "topic").expect("unsubscribe ok");
}

// ==================== topic 命名空间门禁 ====================

/// 他人命名空间 topic（跨属主订阅 = 窃听他人定向事件流）：拒绝
#[tokio::test]
async fn subscribe_rejects_other_namespace() {
    let ctx = build_host_ctx();
    let err = bus_subscribe(ctx.as_ref(), "com.evil", "com.victim::pty:exit").unwrap_err();
    assert!(err.contains("namespace"), "got: {}", err);
    assert!(err.contains("com.victim"), "错误须点出属主: got: {}", err);
}

/// 他人命名空间 topic（二进制偏好订阅同样拒）：拒绝
#[tokio::test]
async fn subscribe_binary_rejects_other_namespace() {
    let ctx = build_host_ctx();
    let err = bus_subscribe_binary(ctx.as_ref(), "com.evil", "com.victim::blob:chunk").unwrap_err();
    assert!(err.contains("namespace"), "got: {}", err);
}

/// 自己的命名空间 topic：放行（宿主定向投递的正常订阅路径）
#[tokio::test]
async fn subscribe_allows_own_namespace() {
    let ctx = build_host_ctx();
    bus_subscribe(ctx.as_ref(), "com.victim", "com.victim::pty:exit")
        .expect("own namespace must pass");
}

/// 跨命名空间伪发布（他人收件箱投毒）：拒绝
#[tokio::test]
async fn publish_rejects_other_namespace() {
    let ctx = build_host_ctx();
    let err = bus_publish(
        ctx.as_ref(),
        ctx.as_ref(),
        "com.evil",
        "com.victim::pty:exit",
        "{}",
    )
    .unwrap_err();
    assert!(err.contains("namespace"), "got: {}", err);
}

/// 跨命名空间伪发布（二进制发布不得绕过 JSON 面的门禁）：拒绝
#[tokio::test]
async fn publish_binary_rejects_other_namespace() {
    let ctx = build_host_ctx();
    let err = bus_publish_binary(
        ctx.as_ref(),
        ctx.as_ref(),
        "com.evil",
        "com.victim::blob:chunk",
        vec![1, 2],
    )
    .unwrap_err();
    assert!(err.contains("namespace"), "got: {}", err);
}

/// 公开 topic（不含 `::`）不受命名空间门禁影响：既有广播约定零回归
#[tokio::test]
async fn publish_public_topic_unaffected_by_namespace_gate() {
    let ctx = build_host_ctx();
    bus_publish(
        ctx.as_ref(),
        ctx.as_ref(),
        "com.evil",
        "task:status-changed",
        "{}",
    )
    .expect("public topic must pass");
    bus_subscribe(ctx.as_ref(), "com.evil", "peer:consent").expect("public subscribe must pass");
}

/// 退订同样受门禁约束（他人命名空间不可寻址）
#[tokio::test]
async fn unsubscribe_rejects_other_namespace() {
    let ctx = build_host_ctx();
    let err = bus_unsubscribe(ctx.as_ref(), "com.evil", "com.victim::pty:exit").unwrap_err();
    assert!(err.contains("namespace"), "got: {}", err);
}

// ==================== 互调回复道订阅面（之一） ====================

/// 插件订阅他人回复道（窃听互调回复；correlation id 是可猜的单调计数器）：拒绝
#[tokio::test]
async fn subscribe_rejects_reply_lane() {
    let ctx = build_host_ctx();
    let err = bus_subscribe(
        ctx.as_ref(),
        "com.evil",
        "wasmnest.api.reply.com.victim.req-1",
    )
    .unwrap_err();
    assert!(err.contains("reply"), "got: {}", err);
}

/// 自身回复道亦不对 WASM 开放：回复订阅由宿主在 host-api-call 内静态注册
#[tokio::test]
async fn subscribe_rejects_own_reply_lane() {
    let ctx = build_host_ctx();
    let err = bus_subscribe(
        ctx.as_ref(),
        "com.victim",
        "wasmnest.api.reply.com.victim.req-1",
    )
    .unwrap_err();
    assert!(err.contains("reply"), "got: {}", err);
}

/// 二进制偏好订阅回复道同样拒绝
#[tokio::test]
async fn subscribe_binary_rejects_reply_lane() {
    let ctx = build_host_ctx();
    let err = bus_subscribe_binary(
        ctx.as_ref(),
        "com.evil",
        "wasmnest.api.reply.com.victim.req-1",
    )
    .unwrap_err();
    assert!(err.contains("reply"), "got: {}", err);
}

/// 请求道不受回复道门禁影响（服务方必须能订阅 `wasmnest.api.*`）
#[tokio::test]
async fn subscribe_allows_api_request_lane() {
    let ctx = build_host_ctx();
    bus_subscribe(ctx.as_ref(), "com.victim", "wasmnest.api.com.victim.echo")
        .expect("request lane must pass");
}

/// 端到端：B 订阅不到 A 的定向事件流，也就收不到宿主投给 A 的事件
#[tokio::test]
async fn cross_namespace_subscriber_never_receives_directed_event() {
    let ctx = build_host_ctx();
    ctx.message_bus
        .set_dispatcher(Arc::new(NoopDispatcher))
        .await;
    assert!(bus_subscribe(ctx.as_ref(), "com.evil", "com.victim::pty:exit").is_err());

    // 宿主按新形态定向投递给 victim：evil 无订阅者条目，收不到任何投递
    ctx.message_bus.publish(
        "com.victim::pty:exit",
        "host",
        serde_json::json!({ "ptyId": "p-1" }),
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
}
