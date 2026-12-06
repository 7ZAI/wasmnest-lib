//! wasmnest-server-core：服务器内核层
//!
//! **跨传输**的组合装配（`app`：`TransportFace` + `serve`）与链路加密
//! （`link_crypto`：应用策略 / 身份 / 协议执行）。Http 与 WS 面共享的纯机制
//! （流量过滤责任链、指标形状与采集器）在 `wasmnest-server-base`。
//!
//! **「跨传输」不等于「传输无关」（显式记录）**：本 crate 的默认
//! 依赖树**含 actix**（`serve` / `app` 的组合运行时）与 `rusqlite`（`link_crypto`
//! 的 app policy 持久化）。它对 http / ws 是共享的、可依赖倒置的，但不属「宿主无关
//! 默认形态」。
//!
//! 服务器生命周期（启停 / mDNS 广播 / 指标采样 / 状态查询）住宿主 supervisor，
//! 经 `wasmnest_server_base::ports` 的 lifecycle / status 端口与传输面交互——
//! 本 crate 不含 sysinfo，也不持有进程级服务器状态单例。
//!
//! 依赖方向（crate 边界不变量）：http / ws 面只**向下**依赖本 crate，
//! 彼此之间零横向 import；本 crate 不反向引用任何传输面——组合经
//! [`app::TransportFace`] 依赖倒置（宿主组合根装配 faces 注入）。
//!
//! 迁移时对职责边界的两处裁决：
//! - `port_checker` 未随迁（留在宿主 `server/host_port.rs`）：其主体是配置
//!   文件读写（`AppConfig::load/save`）+ 用户选择端口 UI 弹窗
//!   （`tauri_plugin_dialog`），纯宿主交互，不是引擎原语；纯端口扫描逻辑
//!   （`find_next_available_port`）仍留宿主同文件（164 行整体保持宿主侧）。
//! - `link_crypto` 的 DB 读写改 `&rusqlite::Connection`（宿主 `Database` 是
//!   宿主类型，经 `Database::conn()` 暴露）；`init_at_startup` /
//!   `ensure_identity_fingerprint` 改收 `&Path`（宿主壳解析数据目录后传入）。

pub mod app;
pub mod link_crypto;

pub use app::{serve, TransportFace};
