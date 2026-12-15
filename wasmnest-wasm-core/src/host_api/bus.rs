//! 消息总线域 adapter（实现层已上移共享核）
//!
//! 门禁语义（topic 形态机制 / 命名空间门 / 订阅面门 / 互调门 / 发布判定链）在
//! `wasmnest-host-api-core::bus`（双端单点，机制修复一次生效）；本文件只剩
//! 「BusScope + SecurityScope → 共享核 [`BusPorts`]」的 adapter、域函数签名与
//! 投递机制（订阅/退订的异步 spawn——队列与订阅簿是各端形状）。
//!
//! 桌面策略：**总线无权限位**（topic 形态即 ACL）——端口
//! `check_permission` 恒 `true`；互调门经 core-security 授权框架。
//! guest 可见错误文本与 warn 结构化字段逐字保留（`component.rs` 绑定层与本文件
//! 测试调用面零改动）。

use wasmnest_host_api_core::bus as core_bus;
use wasmnest_host_api_core::bus::BusPorts;
use wasmnest_host_api_core::gate::PermissionGate;

use crate::host_api::context::{ApiRegistryScope, BusScope, SecurityScope};

/// [`BusScope`] + [`SecurityScope`] → 共享核 [`BusPorts`] 的桌面 adapter
struct HostBusPorts<'a> {
    bus: &'a dyn BusScope,
    sec: &'a dyn SecurityScope,
}

impl BusPorts for HostBusPorts<'_> {
    fn check_permission(&self, _plugin_id: &str, _permission: &str, _api: &str) -> bool {
        // 桌面总线无权限位（topic 形态即 ACL）；移动端权限位经同一端口注入
        true
    }

    fn authorize_api_call(&self, plugin_id: &str, api: &str) -> bool {
        // 互调门经 core-security 授权框架路由（三段管线；行为与直查注册表等价）
        let req = crate::security::AuthRequest {
            plugin_id,
            resource: crate::security::ResourceKind::ApiCall,
            operation: "invoke",
            target: api,
        };
        self.sec.security().authorize(&req) == crate::security::AuthDecision::Allow
    }

    fn publish_json(&self, topic: &str, sender: &str, payload: serde_json::Value) {
        self.bus
            .message_bus()
            .clone()
            .publish(topic, sender, payload);
    }

    fn publish_binary(&self, topic: &str, sender: &str, payload: Vec<u8>) {
        self.bus
            .message_bus()
            .clone()
            .publish_binary(topic, sender, payload);
    }
}

/// 发布 JSON 消息到 Topic（门禁链在共享核；同步投递，总线内部异步派发）
pub(crate) fn bus_publish(
    bus: &dyn BusScope,
    sec: &dyn SecurityScope,
    plugin_id: &str,
    topic: &str,
    payload_json: &str,
) -> Result<(), String> {
    core_bus::bus_publish(
        &HostBusPorts { bus, sec },
        plugin_id,
        topic,
        payload_json,
        // 桌面无权限位策略（topic 形态即 ACL）
        None::<&PermissionGate<'_>>,
    )
}

/// 发布二进制消息到 Topic（v11）：字节列原样透传（零 JSON 编解码，
/// 可传非 UTF-8 与大载荷）；互调门禁语义与 JSON 发布一致（防绕过）
pub(crate) fn bus_publish_binary(
    bus: &dyn BusScope,
    sec: &dyn SecurityScope,
    plugin_id: &str,
    topic: &str,
    payload: Vec<u8>,
) -> Result<(), String> {
    core_bus::bus_publish_binary(
        &HostBusPorts { bus, sec },
        plugin_id,
        topic,
        payload,
        None::<&PermissionGate<'_>>,
    )
}

/// 订阅 topic
///
/// 异步投递订阅请求，避免在 wasm 调用栈内同步等待 subscribers 写锁：
/// bus 派发路径持 subscribers 读锁执行插件回调（on_message / on_session_lifecycle 等），
/// 若插件在这些回调中订阅/退订，同步等待写锁会与派发任务形成同任务重入死锁。
///
/// 门禁（命名空间/回复道）在共享核、于 spawn **之前**同步判定：错误必须回给
/// guest，不能退化成「返回 Ok 但没订阅上」。
pub(crate) fn bus_subscribe(
    bus: &dyn BusScope,
    plugin_id: &str,
    topic: &str,
) -> Result<(), String> {
    core_bus::check_subscribe_access(plugin_id, topic)?;
    let bus = bus.message_bus().clone();
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        tracing::warn!(plugin_id = %plugin_id, topic = %topic, "bus_subscribe: no runtime context, subscription dropped");
        return Err("bus error: no runtime context".to_string());
    };
    let pid = plugin_id.to_string();
    let t = topic.to_string();
    handle.spawn(async move {
        bus.subscribe_wasm(&pid, &t).await;
    });
    Ok(())
}

/// 以二进制格式偏好订阅（v11）：只接收 publish-binary 投递，
/// JSON 消息对其按格式不匹配拒绝（与 subscribe 同因异步投递）
pub(crate) fn bus_subscribe_binary(
    bus: &dyn BusScope,
    plugin_id: &str,
    topic: &str,
) -> Result<(), String> {
    core_bus::check_subscribe_access(plugin_id, topic)?;
    let bus = bus.message_bus().clone();
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        tracing::warn!(plugin_id = %plugin_id, topic = %topic, "bus_subscribe_binary: no runtime context, subscription dropped");
        return Err("bus error: no runtime context".to_string());
    };
    let pid = plugin_id.to_string();
    let t = topic.to_string();
    handle.spawn(async move {
        bus.subscribe_wasm_binary(&pid, &t).await;
    });
    Ok(())
}

/// 取消订阅（与 subscribe 同因异步投递）
///
/// 只过命名空间门：回复道形态在此不拦——退订是清理动作，必须幂等可用
pub(crate) fn bus_unsubscribe(
    bus: &dyn BusScope,
    plugin_id: &str,
    topic: &str,
) -> Result<(), String> {
    core_bus::check_namespace(
        plugin_id,
        topic,
        "unsubscribe",
        "that plugin (and the host)",
    )?;
    let bus = bus.message_bus().clone();
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        tracing::warn!(plugin_id = %plugin_id, topic = %topic, "bus_unsubscribe: no runtime context, unsubscribe dropped");
        return Err("bus error: no runtime context".to_string());
    };
    let pid = plugin_id.to_string();
    let t = topic.to_string();
    handle.spawn(async move {
        bus.unsubscribe(&pid, &t).await;
    });
    Ok(())
}

/// 请求 topic 的目标 api **声明属主**（回复道 sender 校验依据）
///
/// 与共享核互调门读同一张注册表（`ApiCallAuthorizer` 的命中判定即
/// `registry.contains`），故「门禁放行」与「取到属主」不会漂移。
/// 回复道 / 公开 topic → `None`（无属主可校验）。
///
/// 消费方在桌面装配面（`host_api/api.rs`）；移动形态互调走宿主侧编排，
/// 不消费——单形态共享故保留 + 按形态豁免
#[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
pub(crate) fn api_gate_target_owner(
    reg: &dyn ApiRegistryScope,
    request_topic: &str,
) -> Option<String> {
    let api = request_topic.strip_prefix(core_bus::API_TOPIC_PREFIX)?;
    if api.starts_with("reply.") {
        return None;
    }
    // 走 `gate`（单读锁内同时返回存在性与属主）：门禁判定与回复道
    // sender 校验读同一把锁同一份快照，不被 register/unregister 插缝漂移
    reg.api_registry().gate(api)
}

// ==================== Tests ====================

#[cfg(test)]
#[path = "../tests/host_api/bus/tests.rs"]
mod tests;
