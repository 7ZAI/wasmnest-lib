//! wasmnest-base：WasmNest 共享基础层
//!
//! 传输无关、宿主无关的**共享基础**：错误类型（`error`，宿主 `system::error`
//! 与其同源，经 `pub use` 薄壳回导）、通用 HTTP 响应信封（`api`）、引擎常量
//! （`constants`）、错误边界工具（`error_boundary`）、系统信息（`info`）、网络
//! 配置形状（`config`）、认证中心裁决返回的连接身份（`identity`）、流量过滤
//! 责任链（`filter`）、服务器指标形状与采集器（`metrics`）、服务器状态形状
//! （`status`）与**端口 traits**（`ports`——server 各面反向需要的宿主能力，由
//! 宿主壳注入实现）。
//!
//! 本 crate 是传输面（`-http` / `-websocket`）、对等网络域（`-peer-net`）、
//! 能力域与宿主共同的下层：所有横向共享词汇只有这一份，不存在「组合层 crate」
//! 与「契约 crate」两层薄壳。
//!
//! **传输面组合（`transport` feature）**：`TransportFace` 契约（一个 face =
//! 一条传输面的路由装配 + 可选 app 级中间件链）与 Actix 服务端启动都住
//! [`transport`]，默认关。传输面与组合根显式开启；开启后每条 face 由**独立的**
//! Actix 服务器实例承载，HTTP 与 WebSocket 各自监听自己的端口——没有任何一面
//! 需要为另一面的端口负责。
//!
//! **依赖面（默认形态依赖边界）**：本 crate 的**默认依赖树只依赖
//! 零依赖契约仓**——`AppError::Database(String)` 不再携带 `rusqlite::Error`、
//! `notify` / `link-crypto` 的 `From` impl 已删、`tauri` / `mdns-sd` + `flume` /
//! `sysinfo` + `local-ip-address` / `actix-*` 全部 optional 且 feature **默认关**：
//!
//! | feature | 打开后 | 消费方 |
//! | --- | --- | --- |
//! | `tauri-compat` | `From<tauri::Error> for AppError` | 桌面宿主（显式开） |
//! | `mdns` | `MdnsPort` / `MdnsTypeSubscription` / `ServerPorts.mdns` | `wasmnest-server-peer-net`、桌面宿主 |
//! | `system-info` | `SystemInfo::collect()` / `local_ipv4_addresses()` | 桌面宿主（无头宿主可自行实现 `SystemInfoPort`） |
//! | `transport` | `TransportFace` / 单面服务端启动 / 对等面门禁 | 传输面（`-http` / `-websocket`）、桌面宿主组合根 |
//!
//! 「叶子地基」不是形容词：`cargo tree -e normal` 只应看到 serde / tokio / tracing
//! 这类机制级依赖 + 契约仓；`scripts/check-default-form-deps.sh` 钉住这条判据
//! （只查默认形态，`transport` 等显式 feature 不在判据内）。

/// 通用 HTTP API 响应信封与错误码（传输组合层与 HTTP 面共用）
pub mod api;
pub mod config;
pub mod constants;
pub mod error;
pub mod error_boundary;
/// 传输面标记（listener 注入的信任判据，供 caller 分类与链加密豁免共用）
pub mod face;
/// HTTP 与 WS 收发数据的拦截责任链（面共享的纯机制，零 actix / 零 SQLite）
pub mod filter;
pub mod identity;
pub mod info;
/// 服务器指标数据结构与全局采集器（纯计数器，采样任务住宿主 supervisor）
pub mod metrics;
pub mod ports;
/// 私钥 / 身份文件的「只在不存在时发布」落盘原语（模板见模块文档）
pub mod private_file;
pub mod process;
/// 应用作用域共享服务的租约模板（依赖服务按插件引用记账启停）
pub mod service;
/// 服务器状态的只读形状（状态真源住宿主 supervisor；传输面经端口读取）
pub mod status;
/// 传输面组合契约与 Actix 服务端启动（`transport` feature，默认关）
#[cfg(feature = "transport")]
pub mod transport;
pub mod wire;
/// WS 帧投递降级面（投递结果三态 + 丢弃计数 / 告警标记）：能力域与内核共用的
/// 唯一降级实现，避免同一插件出现两份计数
pub mod ws_frame;
