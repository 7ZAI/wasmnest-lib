//! WS 帧投递的**降级面**（中立机制：投递结果三态 + 丢弃计数 / 告警标记）
//!
//! ## 为什么落在地基层
//!
//! 端点帧的投递结果只有四种（已投递 / 插件未导出 / 投递器未注入 / 投递失败），而
//! **投递发起方有两处**：能力域自己的域函数（`wasmnest-server-websocket`）与内核的
//! 总线插座（`wasmnest-wasm-core` 的 `HostBusPort`）。降级动作（丢弃计数 + 首次
//! warn + 错误日志）必须只有一份实现，否则同一个插件会出现两个计数、两套告警
//! 去重标记。
//!
//! 地基层（本 crate）同时是两边的上游（能力域与内核都依赖它），且这里没有任何
//! 传输/运行时依赖——只做「记一笔」的纯机制，故落这里。领域词汇（帧投递目标、
//! 端口 trait）仍留在各自 crate。
//!
//! ## 计数生命周期
//!
//! 计数与告警标记按插件 id 累计；插件停用 / 热重载时由能力域调 [`clear`] 回收，
//! 避免重载后残留旧计数（与停用回收同批）。

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

/// 帧投递结果（与宿主投递器的三态 + 失败一一对应）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameDispatch {
    /// 已投递给插件的 `events-ws` 导出
    Delivered,
    /// 插件未导出该接口（降级：丢弃 + 首次 warn + 计数）
    NotExported,
    /// 宿主尚未注入投递器（无头 / 两阶段初始化中间态）：不计数不 panic
    Unavailable,
    /// 投递失败（trap / 实例不可用）：宿主已统一记录并触发重载
    Failed(String),
}

impl FrameDispatch {
    /// 从投递器的 `Result<bool, String>` 映射（`Ok(true)` = 已投递，
    /// `Ok(false)` = 未导出）
    pub fn from_dispatch_result(result: Result<bool, String>) -> Self {
        match result {
            Ok(true) => FrameDispatch::Delivered,
            Ok(false) => FrameDispatch::NotExported,
            Err(e) => FrameDispatch::Failed(e),
        }
    }
}

/// 未导出 `events-ws` 的插件被丢弃的帧计数（core-monitor 之外的本地可见性）
static DROPPED_FRAMES: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// 已就「未导出 events-ws」告警过的插件（首次 warn，后续不打，防刷屏）
static DROP_WARNED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// 统一结算一次帧投递结果（**降级的唯一实现**）
///
/// `plugin_id` = 属主插件；`label` = 投递目标标识（客户端域为连接句柄，
/// 服务端域为 `<endpoint_id>/<client_id>`）。
pub fn settle(plugin_id: &str, label: &str, outcome: FrameDispatch) {
    match outcome {
        FrameDispatch::Delivered => {}
        FrameDispatch::NotExported => record_dropped_frame(plugin_id, label),
        FrameDispatch::Unavailable => {
            tracing::debug!(
                plugin_id = %plugin_id,
                target = %label,
                "ws frame dispatch skipped: message bus dispatcher not set"
            );
        }
        FrameDispatch::Failed(e) => {
            // trap 等投递失败由宿主统一记录并触发重载，此处只补上下文
            tracing::error!(
                plugin_id = %plugin_id,
                target = %label,
                error = %e,
                "ws frame dispatch failed"
            );
        }
    }
}

/// 未导出 `events-ws`：丢弃 + 首次 `warn!` + 计数（宿主不缓存）
///
/// 后续每帧**不打日志**：这是按帧触发的丢弃路径，高频流下逐帧 debug 即风暴
/// （与总线投递 / fs 放行同一类）。累计量在首次 warn 里带出，精确计数经
/// [`dropped_frame_count`] 读（测试与排障用）。
pub fn record_dropped_frame(plugin_id: &str, label: &str) {
    let total = {
        let mut counters = DROPPED_FRAMES.lock().unwrap_or_else(|e| e.into_inner());
        let counter = counters.entry(plugin_id.to_string()).or_insert(0);
        *counter += 1;
        *counter
    };
    let first = {
        let mut warned = DROP_WARNED.lock().unwrap_or_else(|e| e.into_inner());
        warned.insert(plugin_id.to_string())
    };
    // 结构化字段：plugin_id 为字段而非消息拼接
    if first {
        tracing::warn!(
            plugin_id = %plugin_id,
            handle = %label,
            dropped_total = total,
            "ws frame dropped: plugin exports no events-ws (frames are not buffered); subscribe state events via host-bus and query snapshots for self-healing"
        );
    }
}

/// 该插件的消息帧丢弃计数（对外诊断面；core-monitor / 排障 / 测试取用）
pub fn dropped_frame_count(plugin_id: &str) -> u64 {
    DROPPED_FRAMES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(plugin_id)
        .copied()
        .unwrap_or(0)
}

/// 该插件是否已就「未导出 events-ws」告警过（排障 / 测试取用）
pub fn drop_warned(plugin_id: &str) -> bool {
    DROP_WARNED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(plugin_id)
}

/// 回收某插件的降级计数与告警标记（插件停用 / 热重载时调用）
pub fn clear(plugin_id: &str) {
    DROPPED_FRAMES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(plugin_id);
    DROP_WARNED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(plugin_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_result_maps_to_three_states() {
        assert_eq!(
            FrameDispatch::from_dispatch_result(Ok(true)),
            FrameDispatch::Delivered
        );
        assert_eq!(
            FrameDispatch::from_dispatch_result(Ok(false)),
            FrameDispatch::NotExported
        );
        assert_eq!(
            FrameDispatch::from_dispatch_result(Err("trap".into())),
            FrameDispatch::Failed("trap".into())
        );
    }

    #[test]
    fn dropped_count_accumulates_and_is_cleared() {
        let plugin = "com.wasmnest.base.test.dropped";
        clear(plugin);
        assert_eq!(dropped_frame_count(plugin), 0);
        settle(plugin, "wsc-x", FrameDispatch::NotExported);
        settle(plugin, "wsc-x", FrameDispatch::NotExported);
        assert_eq!(dropped_frame_count(plugin), 2, "未导出必须计入丢弃计数");
        assert!(drop_warned(plugin), "首次丢弃必须落告警标记");
        // 非降级结果不计数
        settle(plugin, "wsc-x", FrameDispatch::Delivered);
        settle(plugin, "wsc-x", FrameDispatch::Unavailable);
        settle(plugin, "wsc-x", FrameDispatch::Failed("trap".into()));
        assert_eq!(dropped_frame_count(plugin), 2, "只有未导出计入丢弃");
        clear(plugin);
        assert_eq!(dropped_frame_count(plugin), 0, "回收必须清零");
        assert!(!drop_warned(plugin), "回收必须清告警标记");
    }
}
