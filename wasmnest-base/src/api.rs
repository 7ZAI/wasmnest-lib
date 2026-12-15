//! 通用 HTTP API 响应信封与错误码。
//!
//! 传输组合层（对等面门禁）与 HTTP 面共用同一信封形状：`ApiResponse<T>` 是
//! 跨端可解析的统一响应外壳，错误码与 HTTP 网关保持一致。业务 DTO 不在这里；
//! 本模块只承载机制级的请求 / 响应外壳。

use serde::{Deserialize, Serialize};

/// HTTP API 统一响应格式。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiResponse<T: Serialize> {
    pub code: u16,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

impl ApiResponse<()> {
    /// 成功且无数据载荷。
    pub fn ok() -> Self {
        Self {
            code: 0,
            message: "ok".to_string(),
            data: None,
        }
    }

    /// 失败信封：`code` 为稳定机器码，`message` 为人类可读原因。
    pub fn error(code: u16, message: &str) -> Self {
        Self {
            code,
            message: message.to_string(),
            data: None,
        }
    }
}

impl<T: Serialize> ApiResponse<T> {
    /// 成功并携带数据载荷。
    pub fn ok_with_data(data: T) -> Self {
        ApiResponse {
            code: 0,
            message: "ok".to_string(),
            data: Some(data),
        }
    }
}

// HTTP API 错误代码
pub const CODE_INVALID_REQUEST: u16 = 1003;
pub const CODE_PLUGIN_AUTH_FAILED: u16 = 1007;

#[cfg(test)]
mod tests {
    use super::*;

    /// 失败信封的机器码与文案原样保留，数据段不序列化。
    #[test]
    fn error_envelope_keeps_code_and_omits_data() {
        let body = ApiResponse::<()>::error(CODE_PLUGIN_AUTH_FAILED, "denied");
        assert_eq!(body.code, CODE_PLUGIN_AUTH_FAILED);
        assert_eq!(body.message, "denied");
        let json = serde_json::to_value(&body).expect("serialize");
        assert_eq!(json["code"], CODE_PLUGIN_AUTH_FAILED);
        assert!(json.get("data").is_none(), "data 字段应省略：{json}");
    }

    /// 成功信封携带数据时字段名为 camelCase，往返可读。
    #[test]
    fn ok_envelope_roundtrips_payload() {
        let body = ApiResponse::ok_with_data(serde_json::json!({"ok": true}));
        let json = serde_json::to_string(&body).expect("serialize");
        let back: ApiResponse<serde_json::Value> = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.code, 0);
        assert_eq!(back.message, "ok");
        assert_eq!(back.data, Some(serde_json::json!({"ok": true})));
    }
}
