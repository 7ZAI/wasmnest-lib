//! host-websocket 服务端域引擎（插件入站端点）
//!
//! **零业务代码红线**：本模块只做引擎原语——端点生命周期、帧收发、属主仲裁、
//! 按属主回收、事件定向投递；不拼装、不解读任何业务字段（消息格式 / 房间 /
//! 协议 / 重连策略一律由插件构造编排）。
//!
//! ## 范围（客户端域已退役）
//!
//! 出站客户端机制（连接表 / 5 条原语 / 心跳 / 重连 / 帧信封）整面迁入
//! `wasmnest-ws-client-engine`；WIT `host-websocket` 客户端绑定由宿主装配面
//! （桌面 `src-tauri/src/plugin/ws.rs`、移动宿主各自绑定）实现。本文件只保留
//! **服务端域**引擎 API 与 `common-host` 端口 / 生命周期钩子——本 crate 不再
//! `bindgen!` 客户端 WIT，也不再持有第二套出站连接。
//!
//! - **服务端域（入站）**：插件在宿主 WS 服务器上挂载端点
//!   （`/ws/plugin/<owner>/<path>`）。端点表见 [`crate::endpoint`]，连接侧通道见
//!   [`crate::channel::plugin`]——宿主只做引擎级动作（命名空间注入、认证策略
//!   执行、帧转发、按属主回收），**业务语义完全归插件**；
//! - **事件**：状态事件走消息总线属主私有 topic
//!   （`<owner>::ws:client-connect|client-disconnect`，标识在 payload；非属主订阅
//!   被总线门禁拒绝）；消息帧经可选导出 `events-ws` 回调，未导出则丢弃 +
//!   首次 `warn!` + 计数（宿主不缓存）；
//! - **回收**：插件停用 → [`purge_for_plugin`] 摘除其入站端点并下线在线客户端
//!   （只碰本人）。
//!
//! wire 词汇（权限位 / 事件名 / topic 构造 / `EndpointAuth`）住 [`crate::wire`]
//! 自持副本，由测试仓漂移锁钉死；本 crate 零桌面 SDK 直接依赖。

use std::sync::Arc;

use serde::Deserialize;
use wasmnest_base::constants::PLUGIN_WS_ENDPOINT_PATH_MAX_LEN;
#[cfg(feature = "common-host")]
use wasmnest_host_kit::{HostModuleDesc, WasmPluginState};

use crate::endpoint::EndpointAuth;
use crate::plugin_binding::ports::{block_on, WsFrameTarget, WsPorts};
use crate::registry::WsSessionRegistry;
use crate::wire::PERMISSION_WS_SERVER;

/// 宿主能力端口（边界层；见 [`ports`] 模块文档）
pub mod ports;

/// 非属主端点的统一拒绝文案（服务端域属主仲裁）
const NOT_ENDPOINT_OWNER: &str = "not owner of ws endpoint";

fn denied_server() -> String {
    "permission denied: ws:server".to_string()
}

// ==================== 配置 ====================

/// `close-client` 的 close-json 契约（code 缺省由调用域决定）
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloseConfig {
    #[serde(default)]
    code: Option<u16>,
    #[serde(default)]
    reason: Option<String>,
}

/// 插件端点注册 config-json 契约（服务端域）
///
/// **严格解析**（`deny_unknown_fields`）：未知字段一律注册失败——静默忽略会让
/// 「应用以为某项设置生效了、实际没有」。链路加密策略属于应用
/// （`link_crypto::set_app_policy`），不由端点注册声明。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EndpointConfig {
    path: String,
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    max_message_bytes: Option<usize>,
    #[serde(default)]
    max_clients: Option<usize>,
}

// ==================== 服务端域原语（插件入站端点） ====================
//
// 宿主只做引擎级动作：路径命名空间注入、认证策略执行、帧转发、按属主回收。
// 业务语义（消息格式 / 房间 / 协议 / 重连策略）完全归插件。

/// 端点域属主仲裁：未注册 / 非属主 → `Err`（跨插件不可互操作）
fn owned_endpoint(endpoint_id: &str, plugin_id: &str) -> Result<crate::endpoint::EndpointEntry, String> {
    match crate::endpoint::get(endpoint_id) {
        Some(entry) if entry.owner == plugin_id => Ok(entry),
        Some(_) => Err(NOT_ENDPOINT_OWNER.to_string()),
        None => Err(format!("ws endpoint not found: {endpoint_id}")),
    }
}

/// 注册插件端点（`/ws/plugin/<plugin-id>/<path>`，命名空间段由宿主注入，D5）
///
/// 校验顺序：权限门 → 形状校验（空 / 含 `/` / 含 `.` / 超长）→ 认证策略解析
/// → 端点数上限与同插件冲突（失败零副作用）。返回端点句柄 `wse-<uuid>`；
/// 完整挂载路径 = [`wasmnest_server_websocket::endpoint::mount_path`]（插件侧可推导）。
pub fn ws_register_endpoint(ports: &Arc<dyn WsPorts>, plugin_id: &str, config_json: &str) -> Result<String, String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_register_endpoint") {
        return Err(denied_server());
    }
    let config: EndpointConfig =
        serde_json::from_str(config_json).map_err(|e| format!("ws register-endpoint: invalid config: {e}"))?;
    let path = config.path.trim();
    if path.is_empty() {
        return Err("ws register-endpoint: path must not be empty".to_string());
    }
    if path.contains('/') || path.contains('.') {
        return Err("ws register-endpoint: path must not contain '/' or '.'".to_string());
    }
    if path.chars().count() > PLUGIN_WS_ENDPOINT_PATH_MAX_LEN {
        return Err(format!(
            "ws register-endpoint: path too long (max {})",
            PLUGIN_WS_ENDPOINT_PATH_MAX_LEN
        ));
    }
    // 缺省档 = none（WS 历史行为）；未定义取值报错，绝不静默降级为较宽档位
    let auth = EndpointAuth::parse_with(config.auth.as_deref(), EndpointAuth::None)
        .map_err(|e| format!("ws register-endpoint: {e}"))?;
    let entry = crate::endpoint::register(
        plugin_id,
        path,
        auth,
        config.max_clients,
        config.max_message_bytes,
        ports.bus_port(),
    )?;
    Ok(entry.endpoint_id)
}

/// 向端点指定客户端发文本帧
///
/// 客户端不在该端点名下 → `Err`（错配寻址 fail-visible，不静默丢弃）；
/// 出站帧由接收连接的通道过滤链处理（`TrafficChannel::WsPlugin`）
pub fn ws_send_text_to_client(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    endpoint_id: &str,
    client_id: &str,
    text: &str,
) -> Result<(), String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_send_text_to_client") {
        return Err(denied_server());
    }
    owned_endpoint(endpoint_id, plugin_id)?;
    let endpoint = endpoint_id.to_string();
    let client = client_id.to_string();
    let text = text.to_string();
    block_on(ports, async move {
        WsSessionRegistry::global()
            .send_to_endpoint_client(&endpoint, &client, text)
            .await
    })
}

/// 向端点指定客户端发二进制帧
pub fn ws_send_binary_to_client(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    endpoint_id: &str,
    client_id: &str,
    payload: &[u8],
) -> Result<(), String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_send_binary_to_client") {
        return Err(denied_server());
    }
    owned_endpoint(endpoint_id, plugin_id)?;
    let endpoint = endpoint_id.to_string();
    let client = client_id.to_string();
    let payload = payload.to_vec();
    block_on(ports, async move {
        WsSessionRegistry::global()
            .send_binary_to_endpoint_client(&endpoint, &client, payload)
            .await
    })
}

/// 向端点指定客户端发二进制帧（**同步非阻塞**，宿主进程内搬运热路径）
///
/// 权限门与端点属主仲裁与 [`ws_send_binary_to_client`] 完全相同；差别只在传输面
/// 不走异步桥——出站队列满立即返回错误，由搬运方退避重试。
pub fn ws_try_send_binary_to_client(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    endpoint_id: &str,
    client_id: &str,
    payload: &[u8],
) -> Result<(), String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_send_binary_to_client") {
        return Err(denied_server());
    }
    owned_endpoint(endpoint_id, plugin_id)?;
    WsSessionRegistry::global().try_send_binary_to_endpoint_client(endpoint_id, client_id, payload.to_vec())
}

/// 客户端是否仍在该端点名下在线（同步；attach 前置校验）
pub fn ws_is_endpoint_client(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    endpoint_id: &str,
    client_id: &str,
) -> Result<bool, String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_pty_stream_attach") {
        return Err(denied_server());
    }
    owned_endpoint(endpoint_id, plugin_id)?;
    Ok(WsSessionRegistry::global().is_endpoint_client_now(endpoint_id, client_id))
}

/// 向端点全部客户端广播文本帧 → 成功入队客户端数
///
/// 部分失败不回滚（失败明细记 debug，成功数供调用方判定）
pub fn ws_broadcast_text(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    endpoint_id: &str,
    text: &str,
) -> Result<u32, String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_broadcast_text") {
        return Err(denied_server());
    }
    owned_endpoint(endpoint_id, plugin_id)?;
    let endpoint = endpoint_id.to_string();
    let text = text.to_string();
    let sent = block_on(ports, async move {
        WsSessionRegistry::global().broadcast_to_endpoint(&endpoint, text).await
    });
    Ok(sent as u32)
}

/// 向端点全部客户端广播二进制帧 → 成功入队客户端数
pub fn ws_broadcast_binary(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    endpoint_id: &str,
    payload: &[u8],
) -> Result<u32, String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_broadcast_binary") {
        return Err(denied_server());
    }
    owned_endpoint(endpoint_id, plugin_id)?;
    let endpoint = endpoint_id.to_string();
    let payload = payload.to_vec();
    let sent = block_on(ports, async move {
        WsSessionRegistry::global()
            .broadcast_binary_to_endpoint(&endpoint, payload)
            .await
    });
    Ok(sent as u32)
}

/// 踢出端点指定客户端（close-json：`{ code?, reason? }`，缺省 4004）
///
/// 返回是否命中（客户端不在该端点名下 → `false`，幂等不 panic）；
/// 对端随后收到 `client-disconnect` 事件（宿主主动断开，`wasClean = false`）
pub fn ws_close_client(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    endpoint_id: &str,
    client_id: &str,
    close_json: &str,
) -> Result<bool, String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_close_client") {
        return Err(denied_server());
    }
    owned_endpoint(endpoint_id, plugin_id)?;
    let close: CloseConfig =
        serde_json::from_str(close_json).map_err(|e| format!("ws close-client: invalid close-json: {e}"))?;
    // 踢出缺省 4004（关闭理由语义）
    let code = close.code.unwrap_or(4004);
    let reason = close.reason.unwrap_or_else(|| "kicked by plugin".to_string());
    let endpoint = endpoint_id.to_string();
    let client = client_id.to_string();
    Ok(block_on(ports, async move {
        WsSessionRegistry::global()
            .disconnect_endpoint_client(&endpoint, &client, code, &reason)
            .await
    }))
}

/// 关闭端点并回收句柄（含下线全部客户端，close code 4005）
///
/// 返回是否存在该端点（未知句柄 → `Ok(false)`；他人端点 → `Err` 属主仲裁）。
/// 先摘端点再下线客户端：摘除后台的握手立即 404，不再有新客户端接入
pub fn ws_unregister_endpoint(ports: &Arc<dyn WsPorts>, plugin_id: &str, endpoint_id: &str) -> Result<bool, String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_unregister_endpoint") {
        return Err(denied_server());
    }
    let Some(entry) = crate::endpoint::get(endpoint_id) else {
        return Ok(false);
    };
    if entry.owner != plugin_id {
        return Err(NOT_ENDPOINT_OWNER.to_string());
    }
    crate::endpoint::remove(endpoint_id);
    let endpoint = entry.endpoint_id.clone();
    let closed = block_on(ports, async move {
        WsSessionRegistry::global()
            .disconnect_by_endpoint(&endpoint, 4005, "endpoint unregistered")
            .await
    });
    tracing::info!(
        plugin_id = %plugin_id,
        endpoint_id = %endpoint_id,
        clients = closed,
        "plugin ws endpoint unregistered"
    );
    Ok(true)
}

/// 端点在线的客户端清单 → JSON 数组
///
/// `[{ clientId, addr, authenticated, connectedAt }]`（camelCase）——丢弃
/// `client-connect` 事件后的自愈入口；仅属主可查
pub fn ws_list_clients(ports: &Arc<dyn WsPorts>, plugin_id: &str, endpoint_id: &str) -> Result<String, String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_list_clients") {
        return Err(denied_server());
    }
    owned_endpoint(endpoint_id, plugin_id)?;
    let endpoint = endpoint_id.to_string();
    let clients = block_on(ports, async move {
        WsSessionRegistry::global().list_by_endpoint(&endpoint).await
    });
    let list: Vec<serde_json::Value> = clients
        .into_iter()
        .map(|client| {
            serde_json::json!({
                "clientId": client.client_id,
                "addr": client.addr,
                "authenticated": client.authenticated,
                "connectedAt": client.connected_at,
            })
        })
        .collect();
    serde_json::to_string(&list).map_err(|e| format!("ws list-clients: serialization failed: {e}"))
}

/// 本插件已注册端点清单 → JSON 数组
///
/// `[{ endpointId, path, clientCount }]`（camelCase，按挂载路径升序稳定输出）
pub fn ws_list_endpoints(ports: &Arc<dyn WsPorts>, plugin_id: &str) -> Result<String, String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_list_endpoints") {
        return Err(denied_server());
    }
    let entries = crate::endpoint::list_by_owner(plugin_id);
    let mut list: Vec<serde_json::Value> = Vec::with_capacity(entries.len());
    for entry in entries {
        let endpoint = entry.endpoint_id.clone();
        let client_count = block_on(ports, async move {
            WsSessionRegistry::global().endpoint_client_count(&endpoint).await
        });
        list.push(serde_json::json!({
            "endpointId": entry.endpoint_id,
            "path": entry.path,
            "clientCount": client_count,
        }));
    }
    serde_json::to_string(&list).map_err(|e| format!("ws list-endpoints: serialization failed: {e}"))
}

/// 查询端点指定客户端的**已脱敏**连接/认证上下文
///
/// 只返回连接/认证**事实**：`clientId` / `endpointId` / `owner` /
/// `addr` / `authenticated` / `connectedAt` / `authContext?{subject, deviceName,
/// fingerprint}`。约束：
/// - 仅**端点属主**可调（权限 `ws:server` + 属主仲裁，跨插件查询显式拒绝）；
/// - 客户端不存在/不在该端点名下 → `Err`（fail-visible，不返回「成功但无数据」）；
/// - **永不返回 JWT、token、公钥、私钥或配对记录**（凭据红线
///   ——本函数只组装注册表内已脱敏字段，不触碰任何凭据存储）；
/// - `auth: "none"` 连接 `authenticated=false`，`authContext` 省略（不伪造身份）。
pub fn ws_connection_context(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    endpoint_id: &str,
    client_id: &str,
) -> Result<String, String> {
    if !ports.check_permission(plugin_id, PERMISSION_WS_SERVER, "host_websocket_connection_context") {
        return Err(denied_server());
    }
    let entry = owned_endpoint(endpoint_id, plugin_id)?;
    let owner = entry.owner.clone();
    let endpoint = entry.endpoint_id.clone();
    let client = client_id.to_string();
    let endpoint_ctx = endpoint.clone();
    // 先验端点域寻址（跨端点错配 → 显性 Err），再取脱敏条目
    let summary = block_on(ports, async move {
        if !WsSessionRegistry::global()
            .is_endpoint_client(&endpoint_ctx, &client)
            .await
        {
            return None;
        }
        WsSessionRegistry::global().get_client(&client).await
    });
    let Some(c) = summary else {
        return Err(format!("client {client_id} not found in endpoint {endpoint_id}"));
    };
    let mut value = serde_json::json!({
        "clientId": c.client_id,
        "endpointId": endpoint,
        "owner": owner,
        "addr": c.addr,
        "authenticated": c.authenticated,
        "connectedAt": c.connected_at,
    });
    if c.authenticated {
        let mut auth = serde_json::Map::new();
        if let Some(subject) = c.subject {
            auth.insert("subject".to_string(), serde_json::Value::String(subject));
        }
        if let Some(device_name) = c.device_name {
            auth.insert("deviceName".to_string(), serde_json::Value::String(device_name));
        }
        if let Some(fingerprint) = c.fingerprint {
            auth.insert("fingerprint".to_string(), serde_json::Value::String(fingerprint));
        }
        value["authContext"] = serde_json::Value::Object(auth);
    }
    serde_json::to_string(&value).map_err(|e| format!("ws connection-context: serialization failed: {e}"))
}

// ==================== 回收 ====================

/// 回收指定插件的服务端 WS 资源（插件停用 / 卸载时由生命周期钩子调用）
///
/// 只碰本人（`owner` 比对）：先摘端点（后续握手立即 404），再下线其全部在线
/// 客户端（close 4005，属主停用语义）。
///
/// **出站客户端不在这里回收**：连接表已迁 `wasmnest-ws-client-engine`；本 crate
/// 不反向依赖客户端能力域，宿主必须在插件停用 / 卸载路径调用
/// `wasmnest_ws_client_engine::engine::purge_for_plugin`（本钩子只覆盖入站面）。
///
/// 返回被回收的在线客户端数。
pub fn purge_for_plugin(plugin_id: &str, ports: &Arc<dyn WsPorts>) -> usize {
    let mut purged = 0;
    let endpoints = crate::endpoint::purge_for_plugin(plugin_id);
    for entry in endpoints {
        let endpoint = entry.endpoint_id.clone();
        let closed = block_on(ports, async move {
            WsSessionRegistry::global()
                .disconnect_by_endpoint(&endpoint, 4005, "plugin deactivated")
                .await
        });
        purged += closed;
    }

    // 降级计数/告警标记随属主回收，避免插件重载后残留旧计数（计数本体在地基层）
    wasmnest_base::ws_frame::clear(plugin_id);
    if purged > 0 {
        tracing::info!(plugin_id = %plugin_id, connections = purged, "ws plugin ingress resources purged");
    }
    purged
}

// ==================== 帧投递与事件 ====================

/// 服务端域帧投递（插件端点入站帧；标识为 `endpoint_id/client_id`）
///
/// 由端点通道的单条投递任务串行调用，因此**同一连接内的帧按到达序投递**（保序）
pub async fn deliver_endpoint_frame(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    endpoint_id: &str,
    client_id: &str,
    kind: &str,
    payload: Vec<u8>,
) {
    dispatch_frame(
        ports,
        plugin_id,
        WsFrameTarget::EndpointClient { endpoint_id, client_id },
        kind,
        payload,
    )
    .await;
}

/// 把本域端口包装成**中立窄出口**（`server_base::ports::EndpointFrameSink`，issue #17）
///
/// ## 为什么需要这层包装
///
/// 内核的总线插座 `HostBusPort` 要在 `BusPort::deliver_endpoint_frame` 里回灌端点帧，
/// 但它不能持有本域端口类型（那会把 `wasmnest-server-websocket` 拽成内核的无条件
/// 依赖——移动端解析图因此传递拉入 actix/rusqlite）。`wasmnest-base` 里的
/// [`wasmnest_base::ports::EndpointFrameSink`] 只表达「投一帧到某端点对端」
/// 这一件事，适配器**留在能力域**（降级语义与丢弃计数是域内知识）。
///
/// 端宿主装配总线端口时这样注入：
///
/// ```ignore
/// HostBusPort::new(bus, wasmnest_server_websocket::plugin_binding::endpoint_frame_sink(ws_ports))
/// ```
///
/// ## 同步驱动
///
/// 内核的 `BusPort::deliver_endpoint_frame` 是 async，但端口 choke point 在宿主的
/// **同步**总线上；本适配器复用能力域既有的 `block_on`（走宿主 `block_on_any`
/// 实现，多线程运行时 `block_in_place` / current_thread ambient 兜底），与
/// `plugin/ws.rs` 的域函数同一份桥，不复制第二份。
///
/// 降级语义与 [`deliver_endpoint_frame`] 逐字一致：未导出 → 丢弃 + 首次 warn +
/// 计数；投递器未注入 → 只记 debug；投递失败 → error 日志由本域统一落。
pub fn endpoint_frame_sink(ports: Arc<dyn WsPorts>) -> Arc<dyn wasmnest_base::ports::EndpointFrameSink> {
    Arc::new(WsEndpointFrameSink { ports })
}

/// [`endpoint_frame_sink`] 的载体
struct WsEndpointFrameSink {
    ports: Arc<dyn WsPorts>,
}

impl wasmnest_base::ports::EndpointFrameSink for WsEndpointFrameSink {
    fn deliver_endpoint_frame(&self, owner: &str, endpoint_id: &str, client_id: &str, kind: &str, payload: Vec<u8>) {
        let ports = Arc::clone(&self.ports);
        let owner = owner.to_string();
        let endpoint_id = endpoint_id.to_string();
        let client_id = client_id.to_string();
        let kind = kind.to_string();
        ports::block_on(&self.ports, async move {
            deliver_endpoint_frame(&ports, &owner, &endpoint_id, &client_id, &kind, payload).await
        });
    }
}

/// 共同投递语义（服务端域唯一降级路径）
///
/// 宿主投递器未注入（无头/测试的中间态）→ 仅记 debug，不计数也不 panic；
/// 插件未导出 `events-ws` → 降级（丢弃 + 首次 warn + 计数，宿主不缓存）。
///
/// 降级动作本体在 `wasmnest_base::ws_frame::settle`（issue #17：内核的
/// 总线插座也结算同一套语义，两边必须共用一份计数与一份告警去重标记）。
async fn dispatch_frame(
    ports: &Arc<dyn WsPorts>,
    plugin_id: &str,
    target: WsFrameTarget<'_>,
    kind: &str,
    payload: Vec<u8>,
) {
    let label = target.label();
    let outcome = ports.dispatch_frame(plugin_id, target, kind, payload);
    wasmnest_base::ws_frame::settle(plugin_id, &label, outcome);
}

/// 未导出 `events-ws` 的丢弃记录 / 计数（**唯一实现**在地基层，见模块文档）
///
/// 再导出保持既有路径（`plugin_binding::{record_dropped_frame, dropped_frame_count}`）
/// 与既有诊断面不动。
pub use wasmnest_base::ws_frame::{dropped_frame_count, record_dropped_frame};

// ==================== 能力模块装配 ====================
//
// 宿主侧对应物：`src-tauri/src/plugin/ws.rs`（adapter + 开机装配）与
// `component.rs` 的 `HOST_MODULES` 白名单 + 强制引用行。
//
// 客户端 WIT 绑定已迁宿主装配面：本 crate 不再自报客户端 `HostModule`，
// 这里的常量只保留给端口装配器 / 白名单键 / 桌面一致性测试使用。

/// 能力模块名（宿主白名单键 = 装载期日志与错误文案里的模块名）
///
/// **常编译 pub**：adapter 迁宿主后白名单条目
/// （`expect_host_module!`）与装载期一致性核对改在宿主侧引用本常量。
pub const MODULE_NAME: &str = "websocket";

/// 客户端 WIT 接口（与拼装 package 逐字一致）
///
/// 该接口的 `Host` 实现与 linker 注册已迁宿主装配面（桌面
/// `src-tauri/src/plugin/ws.rs`，机制消费 `wasmnest-ws-client-engine`）；
/// 服务端域 `host-websocket-server`（桌面扩展）的 WIT 声明与 `impl Host`
/// 同住桌面宿主（本模块不再注册/声明它）。
pub const MODULE_INTERFACES: &[&str] = &["wasmnest:ws@0.0.1/host-websocket"];

/// 客户端域的权限位（必须与 WIT / SDK 权限表逐字一致）
///
/// 服务端域 `ws:server` 随 `impl Host` 一同归桌面宿主模块（`ws-server`）声明。
pub const MODULE_PERMISSIONS: &[&str] = &["ws:client"];

/// 能力模块描述符（只描述机制，禁带产品名词；桌面宿主自报模块时对照本描述符）
#[cfg(feature = "common-host")]
pub const DESC: HostModuleDesc = HostModuleDesc {
    name: MODULE_NAME,
    interfaces: MODULE_INTERFACES,
    permissions: MODULE_PERMISSIONS,
    abi_min: 14,
};

/// 能力域名（宿主上下文里的键；[`wasmnest_host_kit::ports::HostPorts::domain_ports`]）
///
/// 纯字符串常量（无 WIT 依赖），默认可用：宿主 adapter 在 `common-host` 装配路径
/// 引用它。
pub const DOMAIN: &str = "websocket";

/// 实例级端口槽的强类型 key（issue #19：装配 / 取用两侧共用，错型编译不过）
#[cfg(feature = "common-host")]
pub const PORTS_KEY: wasmnest_host_kit::ports::PortKey<dyn ports::WsPorts> =
    wasmnest_host_kit::ports::PortKey::new(DOMAIN);

/// 停用期回调：回收本插件的服务端 WS 资源（入站端点 + 在线客户端）
///
/// 适配器：域内 [`purge_for_plugin`] 返回回收计数（关停面要用），而钩子契约是
/// `fn(&str)`——计数对「单个插件停用」没有消费者，此处就地记 debug 日志吸收。
///
/// **端口取自进程级装配**（宿主 adapter 开机期装入；未装配即 panic —— fail-visible，
/// 与 guest 首次调本域原语同口径）。
#[cfg(feature = "common-host")]
fn on_plugin_purge(plugin_id: &str) {
    let reclaimed = purge_for_plugin(plugin_id, &ports::ports());
    tracing::debug!(
        plugin_id = %plugin_id,
        count = reclaimed,
        "host-websocket: 服务端资源停用回收完成"
    );
}

/// 生命周期钩子自报
///
/// 接入后内核 `manager/host/activation.rs` 不再直调本域回收入口——这是内核摘掉本域
/// adapter 的前提之一（另一处是 `bus.rs` 的帧投递窄端口）。
#[cfg(feature = "common-host")]
pub static HOOKS: wasmnest_host_kit::DomainHooks = wasmnest_host_kit::DomainHooks {
    name: MODULE_NAME,
    on_manifest_load: None,
    on_plugin_activate: None,
    on_plugin_purge: Some(on_plugin_purge),
};

#[cfg(feature = "common-host")]
wasmnest_host_kit::submit_hooks!(HOOKS);

/// 装配端口的便捷入口（宿主开机期调用）
///
/// 纯 Rust（不依赖 `WasmPluginState`），默认可用：任何宿主持有端口实现即可装配。
pub fn install<P: WsPorts + 'static>(ports: P) {
    ports::install_ports(Arc::new(ports));
}

/// [`ports::install_ports`] 的再导出（宿主 adapter 需要直接装**已构造好的**端口对象：
/// 同一份要同时登记进程级与实例级，不能经 `install` 新建）
pub use ports::install_ports;

/// 取本插件实例该用的端口：**实例级优先**，未装配则回落到进程级装配
///
/// 为什么要两级（见 `wasmnest_host_kit::ports` 模块文档）：进程级只有一格，而一个
/// 进程可以有多份宿主上下文（无头测试每个用例一份）；实例级让端口与**本实例的**
/// 权限管理器 / 消息总线绑定，能力域代码不感知上下文数量。
///
/// 宿主注入的是 `Arc<dyn Any>` 包着的 `Arc<dyn WsPorts>`（能力域的端口类型只有
/// 能力域自己认识，kit 与宿主都不能把它裸存进表），故这里向下转型后**克隆内层
/// Arc**（同形对象，多个实例共享一份 adapter，无副作用）。
///
/// 依赖 `WasmPluginState`（host-kit 类型），随 `common-host` feature 编译。
#[cfg(feature = "common-host")]
pub fn ports_for(state: &WasmPluginState) -> Arc<dyn WsPorts> {
    match wasmnest_host_kit::ports::domain_ports(state.host.as_ref(), PORTS_KEY) {
        Some(ports) => ports,
        None => ports::ports(),
    }
}

/// `host-websocket-server`（桌面扩展服务端域）的 `impl Host`
/// 已迁桌面宿主 `src-tauri/src/plugin/ws.rs`（路径 B 模块 `ws-server`）——
/// 本模块不再生成/实现该 trait；引擎 API（`ws_*` 域函数）仍住本 crate，
/// 被服务器自身（`conn` / 注册表 / 路由）与宿主 e2e 消费。

#[cfg(test)]
mod tests;
