//! WebSocket 传输面
//!
//! 连接骨架（`conn`）、插件端点通道（`channel`）、连接/端点注册表（`registry` /
//! `endpoint`）与路由装配（`routes`：`/ws/plugin/{plugin_id}/{path}` 通用插件端点 +
//! 帧上限）。服务器启动与优雅停机归宿主组合根（本 crate 只提供 face 与连接事实）。
//!
//! **终态**：本 crate 只剩通用传输能力——连接生命周期、
//! 认证策略、帧过滤、限流、端点/连接注册表与按属主回收；旧 `/ws/event` 与
//! `/ws/terminal/session/{id}` 业务路由、宿主 `Message` 业务枚举、会话/终端服务、
//! 输出订阅器与终端协议模块已整体删除（协议归 `com.wasmnest.bedcode` 插件，
//! 宿主只转原始 text/binary 帧）。
//!
//! 依赖方向：只**向下**依赖 `wasmnest-base`（错误 / 常量 / 端口 traits / 过滤链 /
//! 指标 + `transport` feature 的 `TransportFace` 契约）与链路加密域
//! `wasmnest-server-link-crypto`；与 HTTP 面 `wasmnest-server-http` 之间零横向依赖
//! ——两向都由 crate 依赖清单静态钉死（见 `dependency_direction_lock`），本 crate
//! 亦不依赖宿主 crate，也不依赖任何组合装配层。
//!
//! **端口独立**：本面由宿主经 `wasmnest_base::transport::serve_face` 启在自己的
//! 监听端口上（`NetworkConfig::ws_port`），不挂在 HTTP 面的端口上，也不依赖 HTTP
//! 面是否启动。
//!
//! **不依赖宿主类型**：需要宿主做的事全部经 `wasmnest_base::ports::get()` 取注入
//! 端口——`BusPort`（总线发布/订阅 + 插件端点帧投递）、`EventSink`（前端事件）、
//! `ConfigPort`（网络配置）、`RuntimePort`（ambient AppHandle）。服务器启动与生命周期
//! 由宿主组合根持有（本面只提供 [`WebSocketTransportFace`] 与连接注册表）。
//!
//! 认证档位词汇 `EndpointAuth`、权限位 `ws:client` / `ws:server` 与 WS 状态事件
//! 名 / topic 构造为本 crate **自持副本**（[`wire`] 模块；能力域脱绑 P3：默认形态
//! 零 WIT / 零桌面 SDK 依赖）。**边界声明（2026-11-08 P0）**：本 crate 是**传输面**，
//! 默认依赖树含 actix——「任何宿主可直接引用」的承诺不适用于它；
//! 无 actix 的 engine 面拆分留待后续工作。副本与桌面 SDK 原版
//! 逐字一致由测试仓漂移锁 `wasmnest-test/cross-end-tests/tests/wire_drift_locks.rs` 钉死（漂移即红）。
//!
//! **插件绑定层**：[`plugin_binding`] 只保留 `host-websocket` 服务端域引擎 API
//! （端点注册 / 帧投递 / 属主回收）与桌面端口装配面（`ports_for` / 生命周期钩子）。
//! 客户端域机制与 WIT `host-websocket` 接线已迁 `wasmnest-ws-client-engine` + 宿主
//! 装配面：本 crate 不再 `bindgen!`、不再实现客户端 `Host` 或自报客户端模块，
//! 宿主负责模块自报与 linker 注册。服务端 `host-websocket-server` 的声明与
//! `Host` impl 仍归桌面宿主 `plugin/ws.rs`。

pub mod channel;
pub mod conn;
pub mod endpoint;
pub mod plugin_binding;
pub mod registry;
pub mod routes;
pub mod wire;

use actix_web::web;
use wasmnest_base::transport::TransportFace;

pub use routes::configure_routes;

/// WS 面：只装配路由
///
/// WS 没有 app 级中间件——帧级过滤在 `conn` 的收发点做（HTTP 面的 `TrafficFilter`
/// 对 WS 帧是透传的），故 [`TransportFace::wrap`] 走 trait 默认实现。
pub struct WebSocketTransportFace;

impl TransportFace for WebSocketTransportFace {
    fn configure(&self, cfg: &mut web::ServiceConfig) {
        crate::configure_routes(cfg);
    }
}

#[cfg(test)]
mod dependency_direction_lock;
