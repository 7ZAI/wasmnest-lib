//! 服务器状态形状（宿主 supervisor 与传输面共享的只读词汇）
//!
//! 状态真源住宿主（桌面 `server::supervisor`）；本模块只持 DTO 与保守默认值，
//! 供 [`crate::ports::ServerStatusPort`] 与 `/api/health` 消费。

use crate::constants::{DEFAULT_SERVER_PORT, DEFAULT_WS_PORT};

/// 服务器运行状态
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerStatus {
    Stopped,
    Starting,
    Running,
}

impl Default for ServerStatus {
    fn default() -> Self {
        Self::Stopped
    }
}

/// 服务器状态信息（前端查询与健康检查共用）
#[derive(Debug, Clone, serde::Serialize)]
pub struct ServerStatusInfo {
    pub status: ServerStatus,
    /// HTTP 面实际监听端口
    pub port: u16,
    /// WebSocket 面实际监听端口（与 HTTP 面各自独立监听）
    pub ws_port: u16,
    pub local_ips: Vec<String>,
    pub uptime_secs: Option<u64>,
}

impl Default for ServerStatusInfo {
    fn default() -> Self {
        Self {
            status: ServerStatus::default(),
            port: DEFAULT_SERVER_PORT,
            ws_port: DEFAULT_WS_PORT,
            local_ips: Vec::new(),
            uptime_secs: None,
        }
    }
}
