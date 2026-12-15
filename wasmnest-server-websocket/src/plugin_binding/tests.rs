//! `plugin_binding` 服务端域单元测试入口（用例按功能拆至 `tests/`）
//!
//! 客户端域（连接 / 队列 / 权限门 / 关闭语义 / 帧投递）随机制迁入
//! `wasmnest-ws-client-engine`，其测试同住那个 crate；本组只保留服务端端点 /
//! 连接上下文 / 属主仲裁 / 端点限流。

use super::*;
mod connection_context;
mod scaffold;
mod server_domain;
