//! Common API DTOs
//!
//! HTTP API 统一响应格式和错误码已下沉 `wasmnest-base::api`：传输组合层
//! （对等面门禁）与 HTTP 面共用同一信封，避免两份定义漂移。本模块保留原有
//! `crate::dtos::common_dto::*` 路径。

pub use wasmnest_base::api::{ApiResponse, CODE_INVALID_REQUEST, CODE_PLUGIN_AUTH_FAILED};
