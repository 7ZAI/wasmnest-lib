//! Server DTOs
//!
//! 请求/响应数据传输对象
//!
//! 本模块只收传输面自用的机制类型：通用 `ApiResponse` 信封与两个业务码常量。
//! 业务端点（会话 / 配置 / 文件 / git）的路由真身已在插件侧，其跨端 wire 字节形状
//! 由宿主侧集成测试对真实插件回包逐字段锁定，本 crate 不再保留业务形状副本——
//! 黄金字面量分居两仓只会各自漂移。

pub mod common_dto;

pub use common_dto::{ApiResponse, CODE_INVALID_REQUEST, CODE_PLUGIN_AUTH_FAILED};
