use super::*;
use crate::host_api::tests::build_host_ctx;

/// 无头上下文（AppHandle=None）：事件无处投递但返回 Ok（幂等约定）
#[test]
fn emit_event_headless_returns_ok() {
    let ctx = build_host_ctx();
    assert!(emit_event(ctx.as_ref(), "plugin:event", r#"{"ok":true}"#).is_ok());
}

/// 非法 JSON 载荷直接报错（fail-visible）：降级成字符串会让 guest
/// 误以为已投递而前端收到形状不同的载荷
#[test]
fn emit_event_rejects_invalid_json() {
    let ctx = build_host_ctx();
    let err = emit_event(ctx.as_ref(), "plugin:event", "not-json").expect_err("非法 JSON 必须拒绝");
    assert!(
        err.contains("not valid JSON"),
        "错误须点名 JSON 解析失败: {err}"
    );
    // 合法 JSON 在无头上下文仍按幂等约定 Ok
    assert!(emit_event(ctx.as_ref(), "plugin:event", r#"{"ok":true}"#).is_ok());
}
