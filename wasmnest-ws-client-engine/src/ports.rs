//! 宿主端口：本能力域与宿主之间**唯一**的边界
//!
//! ## 设计依据（`wasmnest-discovery-engine::ports` / `wasmnest-base::ports` 先例）
//!
//! 消费方（本 crate）声明端口，宿主实现。本 crate **不依赖平台、不依赖宿主 bin crate、
//! 不依赖任何一侧 SDK**，任何宿主换一个端口实现即可复用。
//!
//! ## 七个方法的取舍
//!
//! | 方法 | 为什么需要它 |
//! | --- | --- |
//! | [`WsClientPorts::check_permission`] | 权限门（`ws:client`）是**宿主安全闸门**，不该可插拔 ⇒ 留宿主，本 crate 只问结果（出站是 SSRF 面，fail-closed） |
//! | [`WsClientPorts::publish`] / `publish_binary` | 事件（JSON）与入站帧（二进制信封）都走**已拼好的完整 topic**；总线订阅方隔离在宿主侧。帧必须走二进制通道：零 JSON 编解码是性能红线（大块终端输出禁止经 JSON 搬运） |
//! | [`WsClientPorts::spawn`] | reader / writer / 重连都是后台任务，**必须挂在宿主运行时上**（宿主调用栈不保证处于 runtime 上下文：wasmtime 的 fiber 内直接 `tokio::spawn` 会 panic） |
//! | [`WsClientPorts::global_token`] | `jwt-auth` 首帧代发要宿主认证状态里的 token（凭据不落插件，C4）；宿主只交出「代发时那一刻的 token 值」 |
//! | [`WsClientPorts::reconnect_bounds`] / `reconnect_policy` | 退避重连的**全局退避单一事实源**在宿主（下限钳制是自愈风暴的教训沉淀）；本 crate 只按策略推进循环 |
//!
//! ## 为什么 `spawn` 返回可取消句柄而不是丢弃
//!
//! 停用回收 / 队列满强关 / 连接关闭收尾都必须能**中止**读或写任务——不中止的话，
//! 已关闭连接的任务会留在宿主运行时里等一个永不到来的唤醒（任务泄漏），
//! 且单插件连接配额会被已死条目占死。故 [`WsTask`] 只暴露 `cancel()`，
//! **不暴露宿主运行时句柄类型**（tokio / tauri 的 `JoinHandle` 不外泄到本 crate）。

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

/// 能力域可用的宿主类型别名（boxed future；`async fn` 在 trait 里会破坏 dyn 兼容）
pub type BoxedTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// 后台任务句柄（宿主实现提供取消能力）
///
/// 本 trait 只承诺「可取消」，不暴露宿主运行时类型。新增能力域若需要等待任务
/// 结束（join），另加方法并同步评估各端实现——当前域不需要。
pub trait WsTask: Send + Sync + 'static {
    /// 取消任务（幂等：重复调用不 panic）
    fn cancel(&self);
}

/// 单条连接的链路帧编解码器（宿主注入；引擎不解释协议字节）
///
/// 方向纪律：writer 任务只调用 `seal_*`（出站），reader 任务只调用 `open_*`（入站）——
/// 两个方向的序号/密钥状态由宿主实现自行隔离（同一对象可同时被两侧调用）。
/// 错误一律显性上抛：引擎据此断开连接并发布 `ws:error`，绝不静默丢帧。
pub trait WsFrameCrypto: Send + Sync {
    /// 加密一条出站文本帧（返回线协议信封/密文）
    fn seal_text(&self, text: String) -> Result<String, String>;
    /// 加密一条出站二进制帧
    fn seal_binary(&self, payload: Vec<u8>) -> Result<Vec<u8>, String>;
    /// 解密一条入站文本帧
    fn open_text(&self, text: String) -> Result<String, String>;
    /// 解密一条入站二进制帧
    fn open_binary(&self, payload: Vec<u8>) -> Result<Vec<u8>, String>;
}

/// 一次连接的帧加密握手工厂（宿主注入；`None` = 明文连接）
///
/// 生命周期与 `connect` 尝试一致：每次建连/重连新造一个（临时密钥、序号从零开始）。
/// 引擎只负责在升级请求上追加 [`Self::request_headers`] 并在收到响应头后调用
/// [`Self::complete`]；协议细节（头名、策略横幅、密钥派生、strict 裁决）全归宿主。
pub trait WsFrameCryptoFactory: Send + Sync {
    /// 追加到升级请求的头（同名覆盖插件自带头：传输面头不允许被业务覆盖）
    fn request_headers(&self) -> Vec<(String, String)>;
    /// 用 101 响应头完成握手；`Ok(None)` = 服务端未接受/不需要加密（明文继续）
    fn complete(
        &self,
        response_headers: &[(String, String)],
    ) -> Result<Option<Arc<dyn WsFrameCrypto>>, String>;
}

/// WS 自动重连的退避策略面
///
/// 策略对象由宿主实现（真源 = 宿主全局退避：指数退避 + 抖动 + 下限钳制）；
/// 本 crate 只按「排期 → 等延迟 → 重建连接 → 成功回报」推进循环。
#[async_trait]
pub trait ReconnectPolicy: Send + Sync {
    /// 推进一轮排期（无限重试下恒 `Some`；防御性保留放弃分支）
    async fn start(&self) -> Option<()>;
    /// 当前轮次的退避延迟
    async fn get_delay(&self) -> Duration;
    /// 重连成功回报（重置退避状态）
    async fn on_success(&self);
}

/// 宿主能力端口
///
/// 实现方是各端宿主的适配器（移动端见 fork crate 的 `MobileWsClientPorts`）。
/// 实现应当尽量做成**可克隆的轻量句柄**——reader / writer / 重连任务都会长期持有
/// 本端口（`'static`），故字段只放 `Arc` / 可克隆宿主句柄。
pub trait WsClientPorts: Send + Sync + 'static {
    /// 权限判定：出站连接是 SSRF 面（插件可代宿主访问任意 `ws://` 地址），
    /// 权限位独立且 **fail-closed**（未在 manifest 声明即拒）。
    ///
    /// 返回 `false` 时**宿主侧**应已落结构化 `warn`（字段
    /// `plugin_id` / `permission` / `api`）；本 crate 只负责把拒绝转成统一错误文案。
    fn check_permission(&self, plugin_id: &str) -> bool;

    /// 全局 JWT token（`jwt-auth` 首帧代发用）；未认证时空串。
    ///
    /// 凭据只记长度不落明文，本 crate 侧也不打印其值。
    fn global_token(&self) -> String;

    /// 重连退避钳制边界 `(min_delay_ms, max_delay_ms)`（宿主全局常量的投影；
    /// 本 crate 在运行期取，不持常量副本——杜绝双真源漂移）
    fn reconnect_bounds(&self) -> (u64, u64);

    /// 重连策略对象（参数钳制已在域内完成，宿主实现只出策略）
    fn reconnect_policy(
        &self,
        max_retries: u32,
        base_ms: u64,
        max_ms: u64,
    ) -> Box<dyn ReconnectPolicy>;

    /// 向**已拼好的完整 topic** 投递 JSON 状态事件
    ///
    /// topic 由 [`Self::event_topic`] 拼好（属主私有命名空间）；宿主只负责
    /// 「往这个 topic 上发」并做总线的订阅方隔离。
    fn publish(&self, topic: &str, payload: serde_json::Value);

    /// 生成属主私有状态事件 topic
    ///
    /// **默认 = 引擎自持 wire**（`<plugin-id>:ws:<event>`，移动 SDK 形状）。
    /// 宿主的总线命名空间与 SDK 形状不一致时覆写（桌面 SDK 的私有命名空间是
    /// `<owner>::ws:<event>`）——topic 形状是宿主总线契约，不是引擎机制。
    fn event_topic(&self, plugin_id: &str, event: &str) -> String {
        crate::wire::ws_event_topic(event, plugin_id)
    }

    /// 生成属主私有入站帧 topic
    ///
    /// 默认 = 引擎自持 wire；宿主总线命名空间不一致时覆写（与 [`Self::event_topic`] 同源）。
    fn message_topic(&self, plugin_id: &str) -> String {
        crate::wire::ws_message_topic(plugin_id)
    }

    /// 向**已拼好的完整 topic** 投递二进制帧信封（零 JSON 编解码）
    fn publish_binary(&self, topic: &str, payload: Vec<u8>);

    /// 投递一条入站帧（属主私有的**事件面**，不是总线 topic）
    ///
    /// 默认 = 总线二进制 topic + 帧信封（移动 SDK 的 `subscribe-binary` 消费面，
    /// 含 [`crate::wire::frame_envelope`] 字节布局）。桌面 SDK 的消费面是
    /// `events-ws` 导出回调（不经总线），宿主覆写本方法直接定向投递给插件实例；
    /// 未导出时的降级语义（丢弃 + 计数）由宿主实现复用既有 dispatcher。
    fn deliver_frame(&self, plugin_id: &str, handle: &str, kind: &str, payload: Vec<u8>) {
        let kind = if kind == "binary" {
            crate::wire::WS_FRAME_KIND_BINARY
        } else {
            crate::wire::WS_FRAME_KIND_TEXT
        };
        self.publish_binary(
            &self.message_topic(plugin_id),
            crate::wire::frame_envelope(kind, handle, &payload),
        );
    }

    /// 在**宿主运行时**上派生后台任务，返回可取消句柄
    ///
    /// `task_name` 供宿主侧错误边界 / 日志标识任务（如 `ws_client_writer`）。
    /// 宿主实现应包上 panic 错误边界（任务 panic 不得静默终止，也不得污染宿主状态）。
    fn spawn(&self, task_name: &'static str, task: BoxedTask) -> Arc<dyn WsTask>;

    /// 本次连接的链路帧加密工厂；`None` = 明文连接（默认：本宿主无链路加密概念）
    ///
    /// 宿主按“本机开关 + 信任锚 + 目标是否已配对”自行裁决；引擎只消费结果。
    fn frame_crypto(&self, _plugin_id: &str, _url: &str) -> Option<Arc<dyn WsFrameCryptoFactory>> {
        None
    }
}
