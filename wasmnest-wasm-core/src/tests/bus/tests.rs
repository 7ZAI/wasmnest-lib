//! 单元测试面（从 `bus.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`bus::tests`），私有项可见性不变。

use super::*;
use std::sync::mpsc::{Receiver, Sender};

/// 某 topic 当前订阅者条数（测试侧诊断：回复道 / 定向 topic 的订阅泄漏与收敛核对）
///
/// 生产面无消费方：实现随测试面本地保留（`subscribers` 是 `bus` 的私有字段，
/// 本模块是其子模块）。
impl MessageBus {
    pub(crate) async fn subscriber_count(&self, topic: &str) -> usize {
        self.subscribers
            .read()
            .await
            .get(topic)
            .map(|subs| subs.len())
            .unwrap_or(0)
    }
}

/// 测试用端点帧出口工厂：内核侧窄出口（绑定传入的总线、不做权限判定）
///
/// 生产路径这份由宿主 adapter 喂入（能力域 `endpoint_frame_sink` 包装）；
/// 内核测试二进制里直接以 [`BusBoundWsPorts::new`] 构造。出口类型是**地基层中立
/// trait**，内核不认识能力域端口类型。
fn test_ws_ports_factory(
) -> Arc<dyn Fn(&Arc<MessageBus>) -> Arc<dyn wasmnest_base::ports::EndpointFrameSink> + Send + Sync>
{
    Arc::new(|bus: &Arc<MessageBus>| Arc::new(crate::bus::BusBoundWsPorts::new(Arc::clone(bus))))
}
use std::time::Duration;

/// 测试用消息投递器 — 记录投递到 std mpsc 通道
///
/// dispatch_to_wasm 是同步方法（在 spawn 的投递任务中调用），
/// 测试线程用 recv_timeout 等待断言，避免依赖 sleep 猜测时序
struct TestDispatcher {
    /// 视为已激活的插件 ID 集合（is_activated 按此判断）
    activated: Vec<String>,
    /// 模拟 dispatch 失败的插件 ID 集合（验证单个失败不阻塞其他订阅者）
    fail: Vec<String>,
    /// 每条投递的模拟耗时（制造队列积压，测背压丢弃；零 = 不延迟）
    delay: Duration,
    /// 投递记录通道
    tx: Sender<(String, BusMessage)>,
}

impl MessageDispatcher for TestDispatcher {
    fn dispatch_to_wasm(&self, plugin_id: &str, msg: &BusMessage) -> anyhow::Result<()> {
        if self.fail.iter().any(|p| p == plugin_id) {
            return Err(anyhow::anyhow!(
                "simulated dispatch failure for {}",
                plugin_id
            ));
        }
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        self.tx.send((plugin_id.to_string(), msg.clone()))?;
        Ok(())
    }

    fn is_activated(&self, plugin_id: &str) -> bool {
        self.activated.iter().any(|p| p == plugin_id)
    }
}

/// 测试用静态订阅者 — 收到的消息转发到通道
struct TestHandler {
    tx: Sender<BusMessage>,
}

impl BusMessageHandler for TestHandler {
    fn on_message(&self, msg: &BusMessage) -> anyhow::Result<()> {
        self.tx.send(msg.clone())?;
        Ok(())
    }
}

// 2026-10-08 补：BusPort 端口路径（HostBusPort 经 WasmHandlerAdapter 收 base trait）
// 需要 base 形状的 handler；TestHandler 直接双实现。
// （在途 BusBinding 重构新增的 late_bound 用例此前从未编译过——wasm-core 测试
// 自整核抽出后未跑，修复仅为解除全量测试的编译阻塞）
// 常量下沉：base trait 载荷形状收 base 自持副本（`wire::BusMessage`），
// 转发进 SDK 形状的通道前做值转换（形状一致由 base 侧漂移锁钉死）。
impl wasmnest_base::ports::BusMessageHandler for TestHandler {
    fn on_message(&self, msg: &wasmnest_base::wire::BusMessage) -> anyhow::Result<()> {
        self.tx.send(BusMessage {
            topic: msg.topic.clone(),
            sender: msg.sender.clone(),
            payload: msg.payload.clone(),
            payload_binary: msg.payload_binary.clone(),
            timestamp: msg.timestamp,
        })?;
        Ok(())
    }
}

/// 构造测试 dispatcher（activated 之外的插件一律视为未激活）
fn test_dispatcher(
    activated: &[&str],
) -> (Arc<dyn MessageDispatcher>, Receiver<(String, BusMessage)>) {
    let (tx, rx) = std::sync::mpsc::channel();
    (
        Arc::new(TestDispatcher {
            activated: activated.iter().map(|s| s.to_string()).collect(),
            fail: Vec::new(),
            delay: Duration::ZERO,
            tx,
        }),
        rx,
    )
}

/// 构造测试静态订阅者（wasm-core 形状，MessageBus 直连路径）
fn test_handler() -> (Box<dyn BusMessageHandler>, Receiver<BusMessage>) {
    let (tx, rx) = std::sync::mpsc::channel();
    (Box::new(TestHandler { tx }), rx)
}

/// 构造测试静态订阅者（base 形状，HostBusPort 端口路径；2026-10-08 补）
fn test_base_handler() -> (
    Box<dyn wasmnest_base::ports::BusMessageHandler>,
    Receiver<BusMessage>,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    (Box::new(TestHandler { tx }), rx)
}

/// 等待投递结果，超时视为未投递
fn wait_delivery<T>(
    rx: &Receiver<T>,
    timeout: Duration,
) -> Result<T, std::sync::mpsc::RecvTimeoutError> {
    rx.recv_timeout(timeout)
}

// ==================== 发布与投递 ====================

/// 无任何订阅者时 publish 不 panic，消息静默丢弃
#[tokio::test(flavor = "multi_thread")]
async fn test_publish_no_subscribers_no_panic() {
    let bus = MessageBus::new();
    bus.publish("topic:no-sub", "sender-a", serde_json::json!({"v": 1}));
    // 给 spawn 的投递任务一点执行时间，验证不崩溃
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// 在无 runtime 上下文中 publish 直接丢弃消息，不 panic
///
/// 同步 host function 之外调用（如测试线程无 tokio runtime）时，
/// try_current 失败走警告分支
#[test]
fn test_publish_outside_runtime_drops_without_panic() {
    let bus = MessageBus::new();
    bus.publish("topic:x", "sender-a", serde_json::json!(1));
}

/// dispatcher 未注入时（两阶段初始化的中间态）消息被丢弃而非 panic
#[tokio::test(flavor = "multi_thread")]
async fn test_publish_without_dispatcher_drops_message() {
    let bus = MessageBus::new();
    bus.subscribe_wasm("plugin-b", "topic:demo").await;
    bus.publish("topic:demo", "sender-a", serde_json::json!({"v": 1}));
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// WASM 订阅者收到完整 BusMessage：topic/sender/payload 原样透传，时间戳非 0
#[tokio::test(flavor = "multi_thread")]
async fn test_wasm_subscriber_receives_published_message() {
    let bus = MessageBus::new();
    let (dispatcher, rx) = test_dispatcher(&["plugin-b"]);
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm("plugin-b", "task:status-changed").await;

    let payload = serde_json::json!({"taskId": "t-1", "status": "running"});
    bus.publish("task:status-changed", "plugin-a", payload.clone());

    let (plugin_id, msg) =
        wait_delivery(&rx, Duration::from_secs(2)).expect("WASM 订阅者应收到消息");
    assert_eq!(plugin_id, "plugin-b");
    assert_eq!(msg.topic, "task:status-changed");
    assert_eq!(msg.sender, "plugin-a");
    assert_eq!(msg.payload, payload);
    assert!(msg.timestamp > 0, "时间戳应为当前毫秒，非 0");
}

/// 消息不投递给发送者自己，但其他订阅者正常收到
#[tokio::test(flavor = "multi_thread")]
async fn test_publish_does_not_deliver_to_sender() {
    let bus = MessageBus::new();
    let (dispatcher, rx) = test_dispatcher(&["plugin-a", "plugin-b"]);
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm("plugin-a", "topic:echo").await;
    bus.subscribe_wasm("plugin-b", "topic:echo").await;

    bus.publish("topic:echo", "plugin-a", serde_json::json!(1));

    let (plugin_id, _) = wait_delivery(&rx, Duration::from_secs(2)).expect("plugin-b 应收到");
    assert_eq!(plugin_id, "plugin-b");
    // 发送者 plugin-a 被跳过，通道不应再有第二条消息
    assert!(wait_delivery(&rx, Duration::from_millis(300)).is_err());
}

/// topic 不匹配的发布不投递
#[tokio::test(flavor = "multi_thread")]
async fn test_publish_topic_mismatch_not_delivered() {
    let bus = MessageBus::new();
    let (dispatcher, rx) = test_dispatcher(&["plugin-b"]);
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm("plugin-b", "topic:a").await;

    bus.publish("topic:b", "plugin-a", serde_json::json!(1));
    assert!(wait_delivery(&rx, Duration::from_millis(300)).is_err());
}

/// 同一插件重复订阅同一 topic 只投递一次（subscribe_wasm 去重）
#[tokio::test(flavor = "multi_thread")]
async fn test_duplicate_wasm_subscribe_delivers_once() {
    let bus = MessageBus::new();
    let (dispatcher, rx) = test_dispatcher(&["plugin-b"]);
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm("plugin-b", "topic:dup").await;
    bus.subscribe_wasm("plugin-b", "topic:dup").await;

    bus.publish("topic:dup", "plugin-a", serde_json::json!(1));

    let (plugin_id, _) = wait_delivery(&rx, Duration::from_secs(2)).expect("应收到一条消息");
    assert_eq!(plugin_id, "plugin-b");
    assert!(wait_delivery(&rx, Duration::from_millis(300)).is_err());
}

/// 未激活的 WASM 订阅者被跳过，已激活的订阅者正常收到
#[tokio::test(flavor = "multi_thread")]
async fn test_inactive_wasm_subscriber_skipped() {
    let bus = MessageBus::new();
    let (dispatcher, rx) = test_dispatcher(&["plugin-c"]);
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm("plugin-b", "topic:act").await;
    bus.subscribe_wasm("plugin-c", "topic:act").await;

    bus.publish("topic:act", "plugin-a", serde_json::json!(1));

    let (plugin_id, _) = wait_delivery(&rx, Duration::from_secs(2)).expect("激活的订阅者应收到");
    assert_eq!(plugin_id, "plugin-c");
    assert!(wait_delivery(&rx, Duration::from_millis(300)).is_err());
}

/// 单个插件 dispatch 失败（如 WASM 运行时错误）不阻塞其他订阅者
#[tokio::test(flavor = "multi_thread")]
async fn test_dispatch_error_does_not_block_other_subscribers() {
    let bus = MessageBus::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let dispatcher: Arc<dyn MessageDispatcher> = Arc::new(TestDispatcher {
        activated: vec!["plugin-b".to_string(), "plugin-c".to_string()],
        fail: vec!["plugin-b".to_string()],
        delay: Duration::ZERO,
        tx,
    });
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm("plugin-b", "topic:multi").await;
    bus.subscribe_wasm("plugin-c", "topic:multi").await;

    bus.publish("topic:multi", "plugin-a", serde_json::json!(1));

    let (plugin_id, _) = wait_delivery(&rx, Duration::from_secs(2))
        .expect("plugin-c 应收到（plugin-b 的失败不影响它）");
    assert_eq!(plugin_id, "plugin-c");
}

// ==================== 静态订阅者 ====================

/// 静态订阅者通过 Rust callback 收到消息（dispatcher 未注入时也不受影响，见下方测试）
#[tokio::test(flavor = "multi_thread")]
async fn test_static_subscriber_receives_message() {
    let bus = MessageBus::new();
    // 生产环境 PluginHost 构造完成后必注入 dispatcher，静态投递路径不依赖它
    let (dispatcher, _rx_d) = test_dispatcher(&[]);
    bus.set_dispatcher(dispatcher).await;
    let (handler, rx) = test_handler();
    bus.subscribe_static("plugin-c", "topic:static", handler)
        .await;

    bus.publish("topic:static", "plugin-a", serde_json::json!({"n": 42}));

    let msg = wait_delivery(&rx, Duration::from_secs(2)).expect("静态订阅者应收到消息");
    assert_eq!(msg.topic, "topic:static");
    assert_eq!(msg.sender, "plugin-a");
    assert_eq!(msg.payload, serde_json::json!({"n": 42}));
    assert!(msg.timestamp > 0);
}

/// 静态订阅者不依赖 WASM dispatcher：未注入时静态消息仍投递，WASM 订阅者被跳过
#[tokio::test(flavor = "multi_thread")]
async fn test_static_subscriber_receives_without_dispatcher() {
    let bus = MessageBus::new();
    let (handler, rx) = test_handler();
    bus.subscribe_static("plugin-c", "topic:static", handler)
        .await;
    // 同时注册一个 WASM 订阅者，验证未注入 dispatcher 时被跳过而不是阻塞静态投递
    bus.subscribe_wasm("plugin-b", "topic:static").await;

    bus.publish("topic:static", "plugin-a", serde_json::json!(1));

    let msg = wait_delivery(&rx, Duration::from_secs(1))
        .expect("静态订阅者走 Rust callback，不应依赖 WASM dispatcher");
    assert_eq!(msg.sender, "plugin-a");
}

// ==================== 订阅增删 ====================

/// unsubscribe 同时移除 WASM 与静态订阅者；对不存在的 topic 调用不 panic
#[tokio::test(flavor = "multi_thread")]
async fn test_unsubscribe_removes_wasm_and_static() {
    let bus = MessageBus::new();
    let (dispatcher, rx) = test_dispatcher(&["plugin-b"]);
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm("plugin-b", "topic:unsub").await;
    let (handler, _rx_h) = test_handler();
    bus.subscribe_static("plugin-c", "topic:unsub", handler)
        .await;

    bus.unsubscribe("plugin-b", "topic:unsub").await;
    bus.unsubscribe("plugin-b", "topic:not-exist").await;

    bus.publish("topic:unsub", "plugin-a", serde_json::json!(1));
    assert!(wait_delivery(&rx, Duration::from_millis(300)).is_err());
}

/// remove_all_subscriptions 清空插件全部订阅并回收空 topic；其他插件不受影响
#[tokio::test(flavor = "multi_thread")]
async fn test_remove_all_subscriptions_cleans_topics() {
    let bus = MessageBus::new();
    let (dispatcher, rx) = test_dispatcher(&["plugin-b", "plugin-c"]);
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm("plugin-b", "topic:x").await;
    bus.subscribe_wasm("plugin-b", "topic:y").await;
    bus.subscribe_wasm("plugin-c", "topic:y").await;

    bus.remove_all_subscriptions("plugin-b").await;

    bus.publish("topic:x", "plugin-a", serde_json::json!(1));
    bus.publish("topic:y", "plugin-a", serde_json::json!(2));

    // topic:x 应因无订阅者被清空；topic:y 仍投递给 plugin-c
    let (plugin_id, msg) =
        wait_delivery(&rx, Duration::from_secs(2)).expect("plugin-c 应收到 topic:y");
    assert_eq!(plugin_id, "plugin-c");
    assert_eq!(msg.topic, "topic:y");
    assert!(wait_delivery(&rx, Duration::from_millis(300)).is_err());
}

// ==================== v11：二进制载荷与背压 ====================

/// 二进制 roundtrip：非 UTF-8 字节与 MB 级大载荷收发字节一致（零 JSON 编解码）
#[tokio::test(flavor = "multi_thread")]
async fn test_binary_roundtrip_non_utf8_and_large_payload() {
    let bus = MessageBus::new();
    let (dispatcher, rx) = test_dispatcher(&["plugin-b"]);
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm_binary("plugin-b", "blob:transfer").await;

    // 非 UTF-8 字节（含 0xFF/0xFE/0xC3 0x28 等非法 UTF-8 序列）
    let non_utf8: Vec<u8> = vec![0x00, 0xFF, 0xFE, 0x80, 0x41, 0xC3, 0x28];
    bus.publish_binary("blob:transfer", "plugin-a", non_utf8.clone());
    let (plugin_id, msg) =
        wait_delivery(&rx, Duration::from_secs(2)).expect("二进制订阅者应收到非 UTF-8 载荷");
    assert_eq!(plugin_id, "plugin-b");
    assert_eq!(
        msg.payload_binary.as_ref(),
        Some(&non_utf8),
        "非 UTF-8 字节必须原样透传"
    );
    assert_eq!(
        msg.payload,
        serde_json::Value::Null,
        "二进制消息的 JSON 字段恒为 Null"
    );

    // MB 级大载荷（2MB，模 251 校验字节一致性）
    let large: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    bus.publish_binary("blob:transfer", "plugin-a", large.clone());
    let (_, msg) = wait_delivery(&rx, Duration::from_secs(2)).expect("MB 级大载荷应收到");
    assert_eq!(
        msg.payload_binary.as_ref(),
        Some(&large),
        "大载荷字节必须一致"
    );
}

/// JSON 格式偏好的订阅者收不到二进制消息：拒绝 + warn + 拒绝计数进监控
#[tokio::test(flavor = "multi_thread")]
async fn test_json_subscriber_rejects_binary_message() {
    let bus = MessageBus::new();
    let monitor = Arc::new(MetricsRegistry::new());
    bus.set_monitor(monitor.clone()).await;
    let (dispatcher, rx) = test_dispatcher(&["plugin-b"]);
    bus.set_dispatcher(dispatcher).await;
    // 默认 subscribe_wasm = JSON 格式偏好
    bus.subscribe_wasm("plugin-b", "topic:mixed").await;

    bus.publish_binary("topic:mixed", "plugin-a", vec![1, 2, 3]);

    // 格式不匹配：拒绝投递（不进队列），dispatcher 无投递记录
    assert!(
        wait_delivery(&rx, Duration::from_millis(300)).is_err(),
        "JSON 订阅者不得收到二进制消息"
    );
    // 拒绝计数进监控（dropped 不受影响）
    let p = &monitor.snapshot()["plugins"]["plugin-b"]["bus"];
    assert_eq!(p["format_rejected"], 1, "格式拒绝应计数");
    assert_eq!(p["dropped"], 0);
}

/// 二进制格式偏好的订阅者收不到 JSON 消息（对称拒绝 + 对称计数）
#[tokio::test(flavor = "multi_thread")]
async fn test_binary_subscriber_rejects_json_message() {
    let bus = MessageBus::new();
    let monitor = Arc::new(MetricsRegistry::new());
    bus.set_monitor(monitor.clone()).await;
    let (dispatcher, rx) = test_dispatcher(&["plugin-b"]);
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm_binary("plugin-b", "topic:mixed").await;

    bus.publish("topic:mixed", "plugin-a", serde_json::json!({ "v": 1 }));

    assert!(
        wait_delivery(&rx, Duration::from_millis(300)).is_err(),
        "二进制订阅者不得收到 JSON 消息"
    );
    // 对称方向同样进 format_rejected 计数（与 JSON 订阅者拒二进制一致）
    let p = &monitor.snapshot()["plugins"]["plugin-b"]["bus"];
    assert_eq!(p["format_rejected"], 1, "二进制订阅者拒绝 JSON 同样须计数");
    assert_eq!(p["dropped"], 0);
}

/// 队列满丢弃（背压保护）：慢订阅者队列满时消息丢弃、丢弃计数进监控，
/// 且守恒律成立——每条消息要么被投递要么被计数丢弃
#[tokio::test(flavor = "multi_thread")]
async fn test_queue_full_drops_with_monitor_count() {
    const TOTAL: usize = 70;
    const DELAY_MS: u64 = 5; // 消费任务每条投递耗时：制造队列积压

    let bus = MessageBus::new();
    let monitor = Arc::new(MetricsRegistry::new());
    bus.set_monitor(monitor.clone()).await;
    let (tx, rx) = std::sync::mpsc::channel();
    let dispatcher: Arc<dyn MessageDispatcher> = Arc::new(TestDispatcher {
        activated: vec!["plugin-b".to_string()],
        fail: Vec::new(),
        delay: Duration::from_millis(DELAY_MS),
        tx,
    });
    bus.set_dispatcher(dispatcher).await;
    bus.subscribe_wasm("plugin-b", "topic:flood").await;

    // 等消费任务就绪（订阅 spawn 完成）后瞬时灌入 TOTAL 条
    tokio::time::sleep(Duration::from_millis(50)).await;
    for i in 0..TOTAL {
        bus.publish("topic:flood", "plugin-a", serde_json::json!(i));
    }

    // 收齐全部投递（每条 5ms，总耗时约 350ms + 超时余量）
    let mut delivered = 0;
    while rx.recv_timeout(Duration::from_millis(100)).is_ok() {
        delivered += 1;
    }
    let dropped = monitor.snapshot()["plugins"]["plugin-b"]["bus"]["dropped"]
        .as_u64()
        .unwrap_or(0) as usize;

    assert_eq!(
        delivered + dropped,
        TOTAL,
        "守恒：投递 {} + 丢弃 {} == 总数 {}",
        delivered,
        dropped,
        TOTAL
    );
    assert!(
        dropped > 0,
        "慢消费者场景必须出现队列满丢弃（容量 {} < 总数 {}）",
        SUBSCRIBER_QUEUE_CAPACITY,
        TOTAL
    );
}

// ==================== HostBusPort 装配形态（钉死 vs late-bound） ====================

/// 可切换的总线槽（模拟「端口先装配、真实总线后就位」的宿主启动顺序）
fn switchable_bus(initial: Arc<MessageBus>) -> Arc<std::sync::Mutex<Arc<MessageBus>>> {
    Arc::new(std::sync::Mutex::new(initial))
}

/// late-bound 正例 + 切换：装配后把解析目标从 A 切到 B，两次 publish 必须各投其当前目标
///
/// 杀死「构造期捕获总线」的写法（那条写法下第二次仍投 A，本用例红）
#[tokio::test(flavor = "multi_thread")]
// 统一总线插座词汇（单形态，双端编译）：HostBusPort（随宿主迁移）
async fn late_bound_bus_port_publishes_to_current_bus_each_call() {
    use wasmnest_base::ports::BusPort as _;

    let bus_a = Arc::new(MessageBus::new());
    let bus_b = Arc::new(MessageBus::new());
    let (handler_a, rx_a) = test_handler();
    let (handler_b, rx_b) = test_handler();
    bus_a.subscribe_static("sub", "topic:late", handler_a).await;
    bus_b.subscribe_static("sub", "topic:late", handler_b).await;

    let slot = switchable_bus(bus_a.clone());
    let port_slot = slot.clone();
    let port = HostBusPort::late_bound(
        move || port_slot.lock().expect("bus slot lock").clone(),
        test_ws_ports_factory(),
    );

    // 第一次：仍解析到 A
    port.publish("topic:late", "sender-x", serde_json::json!({"phase": 1}));
    let first = wait_delivery(&rx_a, Duration::from_secs(2)).expect("切换前应投递到 A");
    assert_eq!(first.payload, serde_json::json!({"phase": 1}));

    // 宿主完成注册：解析目标切到 B（这就是真实总线就位那一刻）
    *slot.lock().expect("bus slot lock") = bus_b.clone();
    port.publish("topic:late", "sender-x", serde_json::json!({"phase": 2}));

    let second = wait_delivery(&rx_b, Duration::from_secs(2)).expect("切换后应投递到 B");
    assert_eq!(second.payload, serde_json::json!({"phase": 2}));
    assert!(
        wait_delivery(&rx_a, Duration::from_millis(300)).is_err(),
        "切换后的消息不得回投旧总线（否则等于构造期捕获）"
    );
}

/// late-bound 反例：静态订阅注册在**调用当时**的总线上，切目标后旧总线收不到订阅
#[tokio::test(flavor = "multi_thread")]
// 统一总线插座词汇（单形态，双端编译）：HostBusPort（随宿主迁移）
async fn late_bound_bus_port_registers_static_subscriber_on_current_bus() {
    use wasmnest_base::ports::BusPort as _;

    let bus_a = Arc::new(MessageBus::new());
    let bus_b = Arc::new(MessageBus::new());
    let slot = switchable_bus(bus_a.clone());
    let port_slot = slot.clone();
    let port = HostBusPort::late_bound(
        move || port_slot.lock().expect("bus slot lock").clone(),
        test_ws_ports_factory(),
    );

    let (handler, rx) = test_base_handler();
    port.subscribe_static("sub", "topic:sub", handler).await;
    assert_eq!(
        bus_a.subscriber_count("topic:sub").await,
        1,
        "订阅应落在当时解析到的总线 A 上"
    );

    // 切到 B 后重发一次同名订阅：应叠加在 B 上（A 上仍只有 1 个）
    *slot.lock().expect("bus slot lock") = bus_b.clone();
    let (handler2, rx2) = test_base_handler();
    port.subscribe_static("sub2", "topic:sub", handler2).await;
    assert_eq!(
        bus_b.subscriber_count("topic:sub").await,
        1,
        "切换后的订阅应落在 B 上"
    );
    assert_eq!(
        bus_a.subscriber_count("topic:sub").await,
        1,
        "A 上不应出现切换后的订阅"
    );

    // 反向验证：投 B 能收到，A 收不到
    bus_b.publish("topic:sub", "sender-y", serde_json::json!({"to": "b"}));
    let msg = wait_delivery(&rx2, Duration::from_secs(2)).expect("B 上的订阅者应收到消息");
    assert_eq!(msg.payload, serde_json::json!({"to": "b"}));
    assert!(
        wait_delivery(&rx, Duration::from_millis(300)).is_err(),
        "A 上的订阅者不应收到投给 B 的消息"
    );
}

/// late-bound 二进制面：`publish_binary` 同样走当前解析目标
#[tokio::test(flavor = "multi_thread")]
// 统一总线插座词汇（单形态，双端编译）：HostBusPort（随宿主迁移）
async fn late_bound_bus_port_publish_binary_to_current_bus() {
    use wasmnest_base::ports::BusPort as _;

    let bus_a = Arc::new(MessageBus::new());
    let bus_b = Arc::new(MessageBus::new());
    let (dispatcher_a, rx_da) = test_dispatcher(&["plugin-b"]);
    bus_a.set_dispatcher(dispatcher_a).await;
    let (dispatcher_b, rx_db) = test_dispatcher(&["plugin-b"]);
    bus_b.set_dispatcher(dispatcher_b).await;
    bus_a.subscribe_wasm_binary("plugin-b", "blob:late").await;
    bus_b.subscribe_wasm_binary("plugin-b", "blob:late").await;

    let slot = switchable_bus(bus_a.clone());
    let port_slot = slot.clone();
    let port = HostBusPort::late_bound(
        move || port_slot.lock().expect("bus slot lock").clone(),
        test_ws_ports_factory(),
    );

    *slot.lock().expect("bus slot lock") = bus_b.clone();
    let bytes: Vec<u8> = vec![0x00, 0xFF, 0x80];
    port.publish_binary("blob:late", "sender-z", bytes.clone());

    let (_plugin, msg) =
        wait_delivery(&rx_db, Duration::from_secs(2)).expect("二进制应投递到当前总线 B");
    assert_eq!(
        msg.payload_binary.as_ref(),
        Some(&bytes),
        "非 UTF-8 字节必须原样透传到当前总线"
    );
    assert!(
        wait_delivery(&rx_da, Duration::from_millis(300)).is_err(),
        "旧总线不应收到二进制消息"
    );
}

/// 钉死形态回归：`new()` 仍只投给构造时给定的那条总线（无头 harness / 单测装配面）
#[tokio::test(flavor = "multi_thread")]
// 统一总线插座词汇（单形态，双端编译）：HostBusPort（随宿主迁移）
async fn fixed_bus_port_publishes_only_to_its_own_bus() {
    use wasmnest_base::ports::BusPort as _;

    let bus_a = Arc::new(MessageBus::new());
    let bus_b = Arc::new(MessageBus::new());
    let (handler_a, rx_a) = test_handler();
    let (handler_b, rx_b) = test_handler();
    bus_a
        .subscribe_static("sub", "topic:fixed", handler_a)
        .await;
    bus_b
        .subscribe_static("sub", "topic:fixed", handler_b)
        .await;

    let port = HostBusPort::new(
        bus_a.clone(),
        Arc::new(crate::bus::BusBoundWsPorts::new(bus_a.clone())),
    );
    port.publish("topic:fixed", "sender-x", serde_json::json!({"n": 1}));

    let msg = wait_delivery(&rx_a, Duration::from_secs(2)).expect("钉死形态应投给构造时那条总线");
    assert_eq!(msg.payload, serde_json::json!({"n": 1}));
    assert!(
        wait_delivery(&rx_b, Duration::from_millis(300)).is_err(),
        "钉死形态不得投给其他总线"
    );
}
