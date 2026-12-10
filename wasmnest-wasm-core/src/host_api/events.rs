//! 事件域宿主实现（前端事件 / 通知）

/// 发送 Tauri 事件到前端
///
/// 无头上下文（测试）没有 AppHandle，事件无处投递，返回 Ok 保持幂等
///
/// 非法 JSON 载荷直接 `Err`：降级成字符串会让 guest 以为已投递、前端
/// 收到形状不同的载荷、监听方按原 schema 解析运行时失败且无信号——静默降级
/// 的断链形态。插件侧载荷错误应在来源处可见。实现层（严格解析语义）在共享核
/// `wasmnest-host-api-core::events`。
pub(crate) fn emit_event(
    ctx: &crate::host_api::context::WasmHostContext,
    event_name: &str,
    payload_json: &str,
) -> Result<(), String> {
    let json_payload = wasmnest_host_api_core::events::parse_event_payload(payload_json)?;
    let Some(sink) = ctx.events() else {
        tracing::warn!(event = %event_name, "emit_event: no event sink in headless context");
        return Ok(());
    };
    sink.emit(event_name, json_payload)
        .map_err(|e| format!("event emit failed: {}", e))
}

/// 通知投递的实现（原 `host-events-desktop.notify`，2026-10-13 起统一为共享域
/// 契约 `host-notify.notify(title, body, options-json)`）已随 WIT impl 迁各端宿主
/// `src-tauri/src/plugin/notify.rs`（路径 B：域函数 + 单测随域走宿主；内核不再持有
/// `plugin:notify` 事件发射面）。

#[cfg(test)]
#[path = "../tests/host_api/events/tests.rs"]
mod tests;
