//! 消息总线
//!
//! 插件间 Topic 消息总线 — 发布/订阅模式通信
//! 通过 MessageDispatcher trait 解耦与 PluginHost 的循环引用

use crate::monitor::{MetricsRegistry, PluginMetrics};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::RwLock;
// 总线消息载荷统一取共享层 `wasmnest-server-base::wire::BusMessage`（M4）：
// server-base 是双端无条件依赖的共享基础层，wire 形状自持副本由测试仓漂移锁
// （`wasmnest-test/cross-end-tests/tests/wire_drift_locks.rs`）钉住桌面 SDK 原版逐字一致
// （移动 SDK 同名副本同形）；机制面不再按形态引用
// 任一 SDK crate——双端绑定层在入口把 SDK wire 载荷 JSON 往返转成本类型。
// **crate 内引用一律走 `crate::bus::BusMessage`**（此处 pub use 是单点切换），
// 禁止直引 SDK 路径（否则双形态签名漂移）
pub use wasmnest_server_base::wire::BusMessage;

// 端点帧出口取**地基层的中立 trait**（issue #17）：内核不再依赖
// `wasmnest-server-websocket` 的端口类型，帧投递的领域适配器由端宿主装配时注入。
use wasmnest_server_base::ports::EndpointFrameSink;

/// 消息载荷格式（v11）：订阅方声明偏好，格式不匹配的投递被拒绝
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadFormat {
    /// JSON 文本（现状，默认；`publish` 载荷）
    Json,
    /// 二进制字节列（零 JSON 编解码，可传非 UTF-8 与大载荷；`publish-binary` 载荷）
    Binary,
}

/// 每订阅者有界队列容量（v11 背压）：慢订阅者不阻塞发布方，
/// 队列满时新消息丢弃 + warn（plugin_id/topic 结构化字段）+ 丢弃计数进 core-monitor
const SUBSCRIBER_QUEUE_CAPACITY: usize = 64;

// ==================== MessageDispatcher Trait ====================

/// WS 帧投递请求（ABI v14 `events-ws` 可选导出域）
///
/// 与总线消息平行：WS 帧天然文本/二进制双形态且需保序，经 JSON 总线必然
/// base64 膨胀，故走独立导出回调；状态事件仍走总线 topic。
#[derive(Debug, Clone)]
pub enum WsFrameDispatch {
    /// 客户端域：连接句柄 + 帧类型（"text" / "binary"）+ 载荷
    /// （text 为 UTF-8 字节，零 JSON 转义）
    Client {
        handle: String,
        kind: String,
        payload: Vec<u8>,
    },
    /// 服务端域：端点句柄 + 对端 client-id + 帧类型 + 载荷
    EndpointClient {
        endpoint_id: String,
        client_id: String,
        kind: String,
        payload: Vec<u8>,
    },
}

/// 消息投递器 — MessageBus 通过此 trait 将消息投递给插件
///
/// 由 PluginHost 实现，避免 MessageBus 与 PluginHost 循环引用。
///
/// **单形态同步 trait**：投递形态统一为同步调用——
/// 桌面宿主的投递器本来就是同步直驱（PluginHost 实例调用）；移动装配面
/// （fork 曾 async 化）的异步依赖经宿主侧 block_on 桥进入
/// （runtime_util::block_on_async / block_on_ambient），trait 自身不再分叉。
/// 生产移动投递器在移动宿主（移动宿主 `src-tauri` 自持 message_bus），
/// wasm-core 内只剩 noop / 测试替身。
pub trait MessageDispatcher: Send + Sync + 'static {
    /// 投递消息给 WASM 插件（调用 __wasmnest_on_message）
    fn dispatch_to_wasm(&self, plugin_id: &str, msg: &BusMessage) -> anyhow::Result<()>;
    /// 检查插件是否已激活
    fn is_activated(&self, plugin_id: &str) -> bool;

    /// 投递 WS 帧给插件的 `events-ws` 可选导出（ABI v14）
    ///
    /// 返回 `Ok(true)` = 已投递；`Ok(false)` = 插件未导出该接口
    /// （调用方降级处理：丢弃 + 首次 warn + 计数，宿主不缓存）；
    /// `Err` = 投递失败（trap / 实例不可用）。
    ///
    /// 默认实现返回 `Ok(false)`：非生产投递器（测试替身）未接 WS 通道时
    /// 视为「无导出」，不影响既有实现与用例。
    fn dispatch_ws_frame(
        &self,
        _plugin_id: &str,
        _frame: &WsFrameDispatch,
    ) -> anyhow::Result<bool> {
        Ok(false)
    }
}

// ==================== BusMessageHandler Trait ====================

/// 消息处理器 trait — 静态注册插件实现此 trait 接收总线消息
pub trait BusMessageHandler: Send + Sync + 'static {
    fn on_message(&self, msg: &BusMessage) -> anyhow::Result<()>;
}

// ==================== BusSubscriber ====================

/// 订阅者
pub enum BusSubscriber {
    /// WASM 插件订阅者 — 通过 MessageDispatcher 投递
    Wasm {
        plugin_id: String,
        /// 订阅方声明的载荷格式偏好（`subscribe` = Json / `subscribe-binary` = Binary）
        format: PayloadFormat,
        /// 每订阅者有界队列发送端（发布方 try_send；满则丢弃计数进监控）
        tx: mpsc::Sender<BusMessage>,
        /// 丢弃/格式拒绝计数句柄（core-monitor 插件维度）
        metrics: Arc<PluginMetrics>,
    },
    /// 静态注册插件订阅者 — 通过 Rust callback 投递（handler 在消费任务内独占）
    Static {
        plugin_id: String,
        format: PayloadFormat,
        tx: mpsc::Sender<BusMessage>,
    },
}

impl BusSubscriber {
    /// 订阅者插件 ID（发布侧跳过发送者自身 / 日志）
    fn plugin_id(&self) -> &str {
        match self {
            BusSubscriber::Wasm { plugin_id, .. } => plugin_id,
            BusSubscriber::Static { plugin_id, .. } => plugin_id,
        }
    }

    /// 订阅方声明的载荷格式偏好
    fn format(&self) -> PayloadFormat {
        match self {
            BusSubscriber::Wasm { format, .. } => *format,
            BusSubscriber::Static { format, .. } => *format,
        }
    }

    /// 丢弃/格式拒绝计数句柄（WASM 订阅者进 core-monitor；静态订阅者无句柄 → None）
    fn metrics(&self) -> Option<Arc<PluginMetrics>> {
        match self {
            BusSubscriber::Wasm { metrics, .. } => Some(metrics.clone()),
            BusSubscriber::Static { .. } => None,
        }
    }

    /// 入队（队列满 / 已关闭时返回 TrySendError）
    fn try_send(&self, msg: BusMessage) -> Result<(), TrySendError<BusMessage>> {
        match self {
            BusSubscriber::Wasm { tx, .. } | BusSubscriber::Static { tx, .. } => tx.try_send(msg),
        }
    }
}

// ==================== MessageBus ====================

/// 发布任务（FIFO 元素）：`(topic, sender, format, payload_json, payload_binary)`
type PublishJob = (
    String,
    String,
    PayloadFormat,
    serde_json::Value,
    Option<Vec<u8>>,
);

/// 消息总线（宿主侧，全局共享）
pub struct MessageBus {
    /// topic → 订阅者列表
    subscribers: Arc<RwLock<HashMap<String, Vec<BusSubscriber>>>>,
    /// 消息投递器（由 PluginHost 注入，两阶段初始化）
    dispatcher: Arc<RwLock<Option<Arc<dyn MessageDispatcher>>>>,
    /// core-monitor 注册表（订阅者丢弃/格式拒绝计数；PluginHost 初始化时注入）
    monitor: Arc<RwLock<Option<Arc<MetricsRegistry>>>>,
    /// 发布 FIFO：**同步**入队（`UnboundedSender::send` 不阻塞、不需 await），
    /// 由单一消费者任务串行 fan-out 到各订阅者有界队列。
    ///
    /// **为什么必须有这一层（顺序契约）**：原实现每次 publish 都 `handle.spawn`
    /// 一个任务，任务里先 `subscribers.read().await` 再入队——两个相邻 publish 的
    /// 两个任务在锁上竞争，**先发布的可能后入队** ⇒ 订阅者按错序收到消息。
    /// 实测（`移动宿主 src-tauri/tests/terminal_plugin_pipe_e2e.rs` P-003）：
    /// 连续 16 KiB 终端输出帧成对互换，终端按错序渲染（字节连续/顺序契约被破坏）。
    /// 单消费者把「发布序 = 入队序 = 投递序」钉死，且不依赖调用方是否持 runtime。
    publish_tx: mpsc::UnboundedSender<PublishJob>,
    /// FIFO 消费端：首个 publish 时被投递任务取走；`None` = 任务已在跑
    publish_rx: std::sync::Mutex<Option<mpsc::UnboundedReceiver<PublishJob>>>,
}

impl MessageBus {
    /// 创建消息总线（dispatcher / monitor 延迟注入；投递任务首个 publish 时惰性启动）
    pub fn new() -> Self {
        let (publish_tx, publish_rx) = mpsc::unbounded_channel();
        Self {
            subscribers: Arc::new(RwLock::new(HashMap::new())),
            dispatcher: Arc::new(RwLock::new(None)),
            monitor: Arc::new(RwLock::new(None)),
            publish_tx,
            publish_rx: std::sync::Mutex::new(Some(publish_rx)),
        }
    }

    /// 确保单消费者投递任务在跑（惰性；无 runtime 上下文 → false，调用方丢弃消息）
    ///
    /// 幂等：消费端只能被取走一次（`Mutex<Option<Receiver>>` 即护栏）；并发首发布时
    /// 两者都 `send` 进同一 FIFO，入队序仍 = 发布序。
    fn ensure_delivery_task(&self) -> bool {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let rx = {
            let mut guard = self.publish_rx.lock().unwrap_or_else(|p| p.into_inner());
            match guard.take() {
                Some(rx) => rx,
                None => return true, // 已在跑
            }
        };
        let subscribers = self.subscribers.clone();
        let monitor = self.monitor.clone();
        let mut rx = rx;
        handle.spawn(async move {
            // 串行消费：发布序 = 入队序 = 投递序（顺序契约的唯一落点）。
            // 每轮先 `recv().await` 等一条，随后把**同轮已入队**的后续消息一并 fan-out
            //（`try_recv` 循环，顺序不变）——突发发布在同一轮排空，投递节奏不被慢消费方
            // 拖慢；背压仍由每订阅者有界队列的 `try_send` 承担（满即丢弃 + 计数）。
            while let Some((topic, sender, format, payload, payload_binary)) = rx.recv().await {
                Self::fan_out(
                    &subscribers,
                    &monitor,
                    topic,
                    sender,
                    format,
                    payload,
                    payload_binary,
                )
                .await;
                while let Ok((topic, sender, format, payload, payload_binary)) = rx.try_recv() {
                    Self::fan_out(
                        &subscribers,
                        &monitor,
                        topic,
                        sender,
                        format,
                        payload,
                        payload_binary,
                    )
                    .await;
                }
            }
        });
        true
    }

    /// 单消费者 fan-out（原 per-publish 任务体；语义逐字保留：无订阅者丢弃、格式
    /// 不匹配拒绝 + 计数、队列满丢弃 + 计数、成功路径零日志）
    ///
    /// 与发布路径分离的唯一目：把「拿订阅者表读锁」从**发布**挪到**串行投递**——
    /// 发布方只做一次同步 `send`，锁竞争不再影响入队顺序（见 `publish_tx` 注释）。
    async fn fan_out(
        subscribers: &Arc<RwLock<HashMap<String, Vec<BusSubscriber>>>>,
        monitor: &Arc<RwLock<Option<Arc<MetricsRegistry>>>>,
        topic: String,
        sender: String,
        format: PayloadFormat,
        payload: serde_json::Value,
        payload_binary: Option<Vec<u8>>,
    ) {
        // monitor 与订阅者建队列时同一两阶段注入源（消费时动态读取）；此处保持
        // 参数显式，避免 future 重构误删注入面（当前 fan-out 只读订阅者表）
        let _ = monitor;
        let subscribers = subscribers.read().await;
        let Some(subs) = subscribers.get(&topic) else {
            // 无订阅者 → 丢弃。这是**按消息触发**的分支，与下面的成功投递同属热路径，
            // 逐条打 debug 同样会成风暴（实测 task:status-changed 这类「bus + emit + ws
            // 三通道」topic 在无跨插件消费者时每次事件都刷一行）。发布意图由插件侧自己的
            // 日志留痕；本锁见 hot_path_logging_test.rs。
            return;
        };

        let msg = BusMessage {
            topic: topic.to_string(),
            sender: sender.to_string(),
            payload,
            payload_binary,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        };

        for sub in subs.iter() {
            if sub.plugin_id() == &sender {
                continue;
            }
            // 格式偏好不匹配：拒绝投递（不进队列）+ 计数进监控 + warn
            if sub.format() != format {
                if let Some(m) = sub.metrics() {
                    m.record_bus_format_rejected();
                }
                tracing::warn!(
                    plugin_id = %sub.plugin_id(),
                    topic = %topic,
                    format = ?format,
                    "MessageBus: subscriber format mismatch, message rejected"
                );
                continue;
            }
            // 每订阅者有界队列：try_send 失败即丢弃（背压保护），丢弃计数进 core-monitor
            //（plugin 维度）
            match sub.try_send(msg.clone()) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    if let Some(m) = sub.metrics() {
                        m.record_bus_dropped();
                    }
                    tracing::warn!(
                        plugin_id = %sub.plugin_id(),
                        topic = %topic,
                        "MessageBus: subscriber queue full, message dropped"
                    );
                }
                Err(TrySendError::Closed(_)) => {
                    // 订阅者已移除/停用（队列关闭）：消息丢弃、不计数、不打日志
                    // ——停用路径上队列关闭与消息到达同频发生，逐条打日志即风暴
                }
            }
        }
        // 成功入队的路径**不落任何日志**：publish 是按消息触发的热路径，高频数据面
        // topic（PTY 输出通知 ≥50ms/句柄、WS 事件流）会把它打成日志风暴——实测单次
        // 会话 11 分钟刷 9585 行、占开发日志 52% 字节，且每次内容都是
        // `enqueued=1/1 rejected=0` 的零信息重复。投递健康度由 core-monitor 的
        // `bus.dropped` / `bus.format_rejected` 计数承担（本函数异常分支各自 warn），
        // 正常投递无需逐条留痕。
    }

    /// 注入消息投递器（PluginHost 构造完成后调用一次）
    pub async fn set_dispatcher(&self, dispatcher: Arc<dyn MessageDispatcher>) {
        let mut d = self.dispatcher.write().await;
        *d = Some(dispatcher);
    }

    /// 取当前投递器（未注入 → None：两阶段初始化的中间态）
    ///
    /// 供**非总线路径**的定向投递使用：host-websocket（ABI v14）的 `events-ws`
    /// 帧回灌不经 topic 订阅，直接按属主寻址投给插件实例
    pub async fn dispatcher(&self) -> Option<Arc<dyn MessageDispatcher>> {
        self.dispatcher.read().await.clone()
    }

    /// 注入 core-monitor 注册表（订阅者队列满丢弃 / 格式不匹配拒绝计数落点；
    /// 生产路径由 PluginHost::init_message_bus 在首次订阅前注入）
    pub async fn set_monitor(&self, monitor: Arc<MetricsRegistry>) {
        let mut m = self.monitor.write().await;
        *m = Some(monitor);
    }

    /// 发布 JSON 消息
    ///
    /// 异步入队给所有订阅了该 topic 的插件（不投递给发送者自己；格式偏好
    /// 不匹配的订阅者被拒绝，不进队列）。实际投递由每订阅者消费任务异步完成，
    /// 慢订阅者只阻塞自己的队列（背压丢弃），不阻塞发布方与其他订阅者。
    ///
    /// 从同步 host function 上下文调用时，spawn 独立任务入队，避免
    /// block_on_async 嵌套（消费任务内部的同步↔异步桥接已在独立任务中）。
    pub fn publish(&self, topic: &str, sender: &str, payload: serde_json::Value) {
        self.dispatch_publish(topic, sender, PayloadFormat::Json, payload, None);
    }

    /// 发布二进制消息（v11）：字节列原样透传，零 JSON 编解码，
    /// 可传非 UTF-8 与大载荷（MB 级）。仅二进制格式偏好的订阅者接收；
    /// JSON 偏好订阅者被拒绝（格式不匹配）。
    pub fn publish_binary(&self, topic: &str, sender: &str, payload: Vec<u8>) {
        self.dispatch_publish(
            topic,
            sender,
            PayloadFormat::Binary,
            serde_json::Value::Null,
            Some(payload),
        );
    }

    /// 发布公共路径：格式检查 → 每订阅者有界队列入队（满则丢弃 + 计数进监控）
    fn dispatch_publish(
        &self,
        topic: &str,
        sender: &str,
        format: PayloadFormat,
        payload: serde_json::Value,
        payload_binary: Option<Vec<u8>>,
    ) {
        // 同步入队：入队序 = 调用序（顺序契约；见 `publish_tx` 字段注释）。
        // 无 runtime 上下文 = 无法起投递任务 → 与原语义一致丢弃 + warn。
        if !self.ensure_delivery_task() {
            tracing::warn!(topic = %topic, "MessageBus: no runtime context, message dropped");
            return;
        }
        if self
            .publish_tx
            .send((
                topic.to_string(),
                sender.to_string(),
                format,
                payload,
                payload_binary,
            ))
            .is_err()
        {
            tracing::warn!(topic = %topic, "MessageBus: delivery task is gone, message dropped");
        }
    }

    /// 订阅 topic（WASM 插件，JSON 格式偏好，默认路径零回归）
    pub async fn subscribe_wasm(&self, plugin_id: &str, topic: &str) {
        self.subscribe_wasm_with_format(plugin_id, topic, PayloadFormat::Json)
            .await;
    }

    /// 以二进制格式偏好订阅 topic（v11）：只接收 `publish-binary` 投递，
    /// JSON 消息对其按格式不匹配拒绝（宿主按订阅者声明的格式过滤）
    pub async fn subscribe_wasm_binary(&self, plugin_id: &str, topic: &str) {
        self.subscribe_wasm_with_format(plugin_id, topic, PayloadFormat::Binary)
            .await;
    }

    /// 订阅公共路径：建每订阅者有界队列 + spawn 消费任务（recv → dispatch）
    async fn subscribe_wasm_with_format(
        &self,
        plugin_id: &str,
        topic: &str,
        format: PayloadFormat,
    ) {
        let mut subscribers = self.subscribers.write().await;
        let subs = subscribers.entry(topic.to_string()).or_default();
        // 避免重复订阅
        if subs
            .iter()
            .any(|s| matches!(s, BusSubscriber::Wasm { plugin_id: pid, .. } if pid == plugin_id))
        {
            tracing::debug!(plugin_id = %plugin_id, topic = %topic, "MessageBus: plugin already subscribed");
            return;
        }
        // 丢弃/格式拒绝计数句柄：core-monitor 插件维度；monitor 未注入
        // （测试/初始化前）时用临时句柄，计数不落监控——生产路径 monitor
        // 注入（PluginHost::init_message_bus）先于任何订阅，不受影响
        let metrics = {
            let m = self.monitor.read().await;
            m.as_ref()
                .map(|r| r.plugin(plugin_id))
                .unwrap_or_else(|| Arc::new(PluginMetrics::default()))
        };
        // 每订阅者有界队列：发布方 try_send（满则丢弃计数），消费任务串行投递，
        // 慢订阅者只阻塞自己，不阻塞发布方与其他订阅者（背压隔离）
        let (tx, mut rx) = mpsc::channel(SUBSCRIBER_QUEUE_CAPACITY);
        let dispatcher = self.dispatcher.clone();
        let pid = plugin_id.to_string();
        tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                // dispatcher 两阶段注入：消费时动态读取（与旧 publish 路径同语义）
                let dispatcher = dispatcher.read().await.clone();
                let Some(dispatcher) = dispatcher else {
                    tracing::warn!(plugin_id = %pid, "MessageBus: dispatcher not set, WASM message skipped");
                    continue;
                };
                // 投递统一为同步调用（单形态 trait；异步依赖经宿主桥）
                if !dispatcher.is_activated(&pid) {
                    tracing::warn!(plugin_id = %pid, "MessageBus: subscriber not activated, skipping");
                    continue;
                }
                if let Err(e) = dispatcher.dispatch_to_wasm(&pid, &msg) {
                    tracing::error!(plugin_id = %pid, error = %e, "MessageBus: dispatch to WASM plugin failed");
                    continue;
                }
            }
        });
        subs.push(BusSubscriber::Wasm {
            plugin_id: plugin_id.to_string(),
            format,
            tx,
            metrics,
        });
        tracing::info!(plugin_id = %plugin_id, topic = %topic, "MessageBus: plugin subscribed");
    }

    /// 订阅 topic（静态注册插件，JSON 格式偏好）
    pub async fn subscribe_static(
        &self,
        plugin_id: &str,
        topic: &str,
        handler: Box<dyn BusMessageHandler>,
    ) {
        let mut subscribers = self.subscribers.write().await;
        let subs = subscribers.entry(topic.to_string()).or_default();
        // 每订阅者有界队列 + 消费任务（handler 在任务内独占调用）
        let (tx, mut rx) = mpsc::channel(SUBSCRIBER_QUEUE_CAPACITY);
        let pid = plugin_id.to_string();
        tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let Err(e) = handler.on_message(&msg) {
                    tracing::error!(plugin_id = %pid, error = %e, "MessageBus: handler for static plugin failed");
                }
            }
        });
        subs.push(BusSubscriber::Static {
            plugin_id: plugin_id.to_string(),
            format: PayloadFormat::Json,
            tx,
        });
        tracing::info!(plugin_id = %plugin_id, topic = %topic, "MessageBus: static plugin subscribed");
    }

    /// 取消插件对指定 topic 的订阅
    ///
    /// 移除订阅者即 drop 其队列发送端，消费任务随 channel 关闭自动退出
    pub async fn unsubscribe(&self, plugin_id: &str, topic: &str) {
        let mut subscribers = self.subscribers.write().await;
        if let Some(subs) = subscribers.get_mut(topic) {
            let before = subs.len();
            subs.retain(|s| match s {
                BusSubscriber::Wasm { plugin_id: pid, .. } => pid != plugin_id,
                BusSubscriber::Static { plugin_id: pid, .. } => pid != plugin_id,
            });
            if subs.len() < before {
                tracing::info!(plugin_id = %plugin_id, topic = %topic, "MessageBus: plugin unsubscribed");
            }
        }
    }

    /// 某 topic 当前订阅者条数（诊断用：回复道/定向 topic 的订阅泄漏与收敛核对）
    pub async fn subscriber_count(&self, topic: &str) -> usize {
        self.subscribers
            .read()
            .await
            .get(topic)
            .map(|subs| subs.len())
            .unwrap_or(0)
    }

    /// 移除插件的所有订阅（停用时调用）
    ///
    /// 移除订阅者即 drop 其队列发送端，消费任务随 channel 关闭自动退出
    pub async fn remove_all_subscriptions(&self, plugin_id: &str) {
        let mut subscribers = self.subscribers.write().await;
        for (topic, subs) in subscribers.iter_mut() {
            let before = subs.len();
            subs.retain(|s| match s {
                BusSubscriber::Wasm { plugin_id: pid, .. } => pid != plugin_id,
                BusSubscriber::Static { plugin_id: pid, .. } => pid != plugin_id,
            });
            if subs.len() < before {
                tracing::debug!(plugin_id = %plugin_id, topic = %topic, "MessageBus: removed plugin subscription");
            }
        }
        // 清理空 topic
        subscribers.retain(|_, subs| !subs.is_empty());
    }
}

// ==================== HostBusPort（wasm-core-whole-crate 票 M11，从 lib server/ports_impl.rs 抽入） ====================
//
// 统一总线插座词汇（单形态，双端编译）：HostBusPort 打包 MessageBus + **中立的**
// 端点帧出口（`wasmnest_server_base::ports::EndpointFrameSink`，issue #17）——
// 帧投递的领域适配器（`WsPorts` → sink）住在 ws 能力域，由端宿主装配时注入；
// 内核不再认识 `wasmnest-server-websocket` 的端口类型，依赖边因此可摘
//（移动形态解析图不再传递拉入 actix / rusqlite）。

/// 插件消息总线 + 端点帧出口（`bus::MessageBus` + 能力域帧投递的窄包装）
///
/// 原属 lib 的 `server/ports_impl.rs`（包 `MessageBus`——crate 属物），随整核抽出
/// 迁入本 crate；lib 的 `server/ports_impl.rs` 经 `pub use` 垫片再导出，`assemble()`
/// 本体留 lib（组合根唯一性）。
pub struct HostBusPort {
    binding: BusBinding,
}

/// 总线绑定形态：装配期钉死 / 逐次调用解析（late-bound）
enum BusBinding {
    /// 装配期即持有真实总线（bootstrap 之后装配的端口走这一支）
    Fixed {
        bus: Arc<MessageBus>,
        /// 端点帧出口（**构造一次**、不逐帧分配）：内核只认中立 trait
        /// [`EndpointFrameSink`]，具体实现是能力域适配器（ws 域的
        /// `plugin_binding::endpoint_frame_sink`）或内核自带的窄出口
        /// [`BusBoundWsPorts`]。
        ///
        /// **由构造方喂入**（批次 03）：内核不自建能力域端口，本模块只接收。
        frame_sink: Arc<dyn EndpointFrameSink>,
    },
    /// 逐次调用解析当前总线（装配可能早于总线就位，见 [`HostBusPort::late_bound`]）
    ///
    /// 第二分量 = 端点帧出口工厂：late-bound 形态必须能按**当下的**总线现造出口
    /// （出口与总线必须同源，见 [`HostBusPort::frame_sink`]）。
    LateBound(
        Arc<dyn Fn() -> Arc<MessageBus> + Send + Sync>,
        Arc<dyn Fn(&Arc<MessageBus>) -> Arc<dyn EndpointFrameSink> + Send + Sync>,
    ),
}

impl HostBusPort {
    /// 钉死构造：`frame_sink` 由**构造方**给出（绑定到 `bus` 的端点帧出口）
    ///
    /// 为什么必须由构造方给：该出口是能力域 adapter 的产物（端宿主经
    /// `wasmnest_server_websocket::plugin_binding::endpoint_frame_sink` 包装），
    /// 内核不构造它（批次 03）；且它必须绑定到**本实例的**那条总线——多上下文
    /// 场景下出口错绑会把帧投进别的实例。
    pub fn new(bus: Arc<MessageBus>, frame_sink: Arc<dyn EndpointFrameSink>) -> Self {
        Self {
            binding: BusBinding::Fixed { bus, frame_sink },
        }
    }

    /// late-bound 构造：每次调用经 `resolve` 取当前总线，经 `frame_sink_for` 现造出口
    ///
    /// 为什么需要这一支：端口装配**可能早于真实总线就位**——宿主组合根的顺序是
    /// 「建 PluginHost（内部即激活插件，激活期 guest 会立刻调 host-* 原语）→ 注册
    /// AppContext → 装端口」，而总线在 `PluginHost` 构造时创建。装配期把总线钉死
    /// 的话，提前装配出来的那套端口会永远指向占位总线（插件订阅永收不到消息）；
    /// late-bound 让「早装的」与「晚装的」在总线就位后行为一致。
    pub fn late_bound<F>(
        resolve: F,
        frame_sink_for: Arc<dyn Fn(&Arc<MessageBus>) -> Arc<dyn EndpointFrameSink> + Send + Sync>,
    ) -> Self
    where
        F: Fn() -> Arc<MessageBus> + Send + Sync + 'static,
    {
        Self {
            binding: BusBinding::LateBound(Arc::new(resolve), frame_sink_for),
        }
    }

    fn bus(&self) -> Arc<MessageBus> {
        match &self.binding {
            BusBinding::Fixed { bus, .. } => bus.clone(),
            BusBinding::LateBound(resolve, _) => resolve(),
        }
    }

    /// 端点帧出口：钉死形态复用构造期那一份（不逐帧分配）；late-bound 形态
    /// 按**当下的**总线现造（每帧一个 `Arc`，相对 JSON 编码可忽略）
    fn frame_sink(&self) -> Arc<dyn EndpointFrameSink> {
        match &self.binding {
            BusBinding::Fixed { frame_sink, .. } => frame_sink.clone(),
            BusBinding::LateBound(_, frame_sink_for) => frame_sink_for(&self.bus()),
        }
    }
}

// ==================== 总线绑定的帧投递窄端口（总线侧 plumbing） ====================

/// 绑定到某条总线的**端点帧出口**（总线侧 plumbing，不是能力域适配器）
///
/// ## 为什么住在总线侧（批次 03 的裁决 ①）
///
/// 它要的唯一一件事由**总线**提供：把端点帧投给插件的 `events-ws` 导出
/// （`MessageBus::dispatcher`）。它不需要宿主上下文，也**不做权限判定**
/// （能力域入口与完整端口才有权限门）。因此它的语义是「总线接到中立出口 trait
/// 上的适配器」，属机制，留在内核；能力域的**完整端口**（带权限管理器 / 实例绑定）
/// 与真正的降级计数在 `wasmnest-server-websocket` / 端宿主 adapter。
///
/// ## 与 `WsPorts` 的关系（issue #17）
///
/// 本类型曾实现能力域的 `WsPorts`，把 `wasmnest-server-websocket` 拽成内核的
/// 无条件依赖。现在它只实现地基层的中立 trait
/// [`EndpointFrameSink`]：投递结果经
/// `wasmnest_server_base::ws_frame::settle` 结算——**与能力域共用同一份丢弃计数与
/// 告警去重标记**，行为与迁移前逐字一致。
///
/// ## 谁在用
///
/// - [`HostBusPort`] 的端点帧回灌路径（内核侧构造方用的那一份）；
/// - `manager/host/register.rs` 的 WS 端点登记（端点通道据此回灌帧）。
///
/// 消费方在桌面装配面（`manager/host/register.rs`）：移动形态不消费，
/// wasm-core 单形态共享故保留 + 按形态豁免
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub(crate) struct BusBoundWsPorts {
    bus: Arc<MessageBus>,
}

#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
impl BusBoundWsPorts {
    /// 绑定到给定总线（窄出口：无宿主上下文 ⇒ 不做权限判定）
    pub(crate) fn new(bus: Arc<MessageBus>) -> Self {
        Self { bus }
    }
}

impl EndpointFrameSink for BusBoundWsPorts {
    fn deliver_endpoint_frame(
        &self,
        owner: &str,
        endpoint_id: &str,
        client_id: &str,
        kind: &str,
        payload: Vec<u8>,
    ) {
        let label = format!("{endpoint_id}/{client_id}");
        let Some(dispatcher) = crate::runtime_util::block_on_async({
            let bus = Arc::clone(&self.bus);
            async move { bus.dispatcher().await }
        }) else {
            wasmnest_server_base::ws_frame::settle(
                owner,
                &label,
                wasmnest_server_base::ws_frame::FrameDispatch::Unavailable,
            );
            return;
        };
        let frame = WsFrameDispatch::EndpointClient {
            endpoint_id: endpoint_id.to_string(),
            client_id: client_id.to_string(),
            kind: kind.to_string(),
            payload,
        };
        let outcome = wasmnest_server_base::ws_frame::FrameDispatch::from_dispatch_result(
            dispatcher
                .dispatch_ws_frame(owner, &frame)
                .map_err(|e| e.to_string()),
        );
        wasmnest_server_base::ws_frame::settle(owner, &label, outcome);
    }
}

/// base 侧 `BusMessageHandler` → 本 crate 侧 `BusMessageHandler` 适配
///
/// P5 常量下沉后 base trait 载荷形状收 `wasmnest_server_base::wire::BusMessage`
/// （本 crate 总线内部流转保持 SDK `BusMessage`——机制层类型选择）；
/// 两形状逐字一致由 base 侧 wire 漂移锁钉死（测试仓
/// `wasmnest-test/cross-end-tests/tests/wire_drift_locks.rs`），此处做值转换（字段逐个
/// 克隆，零语义变化）。
struct WasmHandlerAdapter(Box<dyn wasmnest_server_base::ports::BusMessageHandler>);

impl BusMessageHandler for WasmHandlerAdapter {
    fn on_message(&self, msg: &BusMessage) -> anyhow::Result<()> {
        self.0.on_message(&wasmnest_server_base::wire::BusMessage {
            topic: msg.topic.clone(),
            sender: msg.sender.clone(),
            payload: msg.payload.clone(),
            payload_binary: msg.payload_binary.clone(),
            timestamp: msg.timestamp,
        })
    }
}

#[async_trait]
impl wasmnest_server_base::ports::BusPort for HostBusPort {
    fn publish(&self, topic: &str, sender: &str, payload: serde_json::Value) {
        self.bus().publish(topic, sender, payload);
    }

    fn publish_binary(&self, topic: &str, sender: &str, payload: Vec<u8>) {
        self.bus().publish_binary(topic, sender, payload);
    }

    async fn subscribe_static(
        &self,
        subscriber: &str,
        topic: &str,
        handler: Box<dyn wasmnest_server_base::ports::BusMessageHandler>,
    ) {
        self.bus()
            .subscribe_static(subscriber, topic, Box::new(WasmHandlerAdapter(handler)))
            .await;
    }

    /// 就绪判据 = 端口已装配（bootstrap 完成）——与迁移前能力域内联的就绪等待
    /// 逐字一致；late-bound 形态在 AppContext 注册前会解析到占位总线，此时
    /// 注册的订阅永远收不到消息，故必须等真实装配完成
    fn is_ready(&self) -> bool {
        wasmnest_server_base::ports::get().is_some()
    }

    async fn deliver_endpoint_frame(
        &self,
        owner: &str,
        endpoint_id: &str,
        client_id: &str,
        kind: &str,
        payload: Vec<u8>,
    ) {
        // 出口是构造方注入的中立 sink（能力域适配器或内核窄出口）：
        // 降级语义（丢弃计数 / 首次 warn / 失败日志）由 sink 实现统一结算，
        // 内核不再认识能力域端口类型（issue #17）。
        self.frame_sink()
            .deliver_endpoint_frame(owner, endpoint_id, client_id, kind, payload);
    }
}

// ==================== Tests ====================

#[cfg(test)]
mod tests;
