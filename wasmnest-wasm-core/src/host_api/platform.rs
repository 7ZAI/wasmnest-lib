//! host-platform 逻辑层 —— 通用平台能力域（Phase 2 收口）
//!
//! 系统对话框等与领域无关的平台交互。
//!
//! ## 选源器（`pick-*`）的双段口径（2026-09-27）
//!
//! 1. **准入门**：manifest 必须**单独声明权限 `fs:pick`**。未声明 → 显性 `Err`，
//!    且**在弹选择器之前**返回（不给「没权限也能弹框看路径列表」留缝）。
//!    选器与 `fs:read` / `fs:write` 分域：它只交付「用户亲手选中的路径」这一层。
//! 2. **结果门**：选择器浏览面不设限（浏览由用户在系统选择器里驱动，宿主不读
//!    任何数据）；选择结束后对**选中项**做 [`FsAuthChecker::authorize_picked`]
//!    授权校验——命中已授权目录前缀则静默放行，未授权的弹一次授权框并按**所在
//!    目录**落账，拒绝 / 超时 / 无弹窗通道 → `Err` 且**不回传路径**（fail-visible：
//!    不得降级成空数组）。
//!
//! ## 选择器本体 = 宿主装配的端口（2026-10-13）
//!
//! 选择器机制本身是**端差异**（桌面原生对话框 Windows IFileDialog / Linux
//! xdg-desktop-portal；移动 SAF 目录树/文件选择器），落在
//! [`crate::host_api::ports::PlatformPickerPort`]：
//!
//! - 桌面：宿主实现（`桌面宿主 src-tauri/src/plugin/platform_picker.rs`）
//!   经 `PluginHost::new` 装配期注入；
//! - 移动：`WasmHostContext::new_with_ports` 用
//!   [`crate::host_api::ports::EnginePortsPlatformPicker`] 把既有 SAF 引擎端口
//!   适配成选择器端口；
//! - 本文件只持**共享机制**：`fs:pick` 权力门 + 选择后授权校验 + JSON 形状——
//!   两端同源，不按端分叉。
//!
//! 历史（host-business-decarriage 收尾）：选源器曾挂在 `peer_engine_transfer`
//! （对等传输域）下经 `peer_net` 转发——那是「peer 命令面复用」时期的错放
//! （pick-* 已判归 host-platform）。单形态收口（2026-10-13）
//! 合并 common（桌面对话框实现）/ bare（移动 SAF 端口）时只保留下桌面版，
//! 移动构建因此编不过（`pick_folders` 在 tauri-plugin-dialog 中是 desktop-only
//! API，Android 无此方法）——端口化后两端各自成立。

use crate::host_api::context::{FsAuthScope, PermissionScope};
use crate::host_api::ports::PlatformPickerPort;
use crate::permission::PERMISSION_FS_PICK;
use crate::runtime_util::block_on_async;
use crate::security::fs_auth::FsAuthChecker;
use std::sync::Arc;

/// 权限门（`fs:pick`）：未声明即拒绝，**且不弹对话框**
///
/// 文案点名缺失的权限位与补法（fail-visible）：插件拿到的错误必须能直接回答
/// 「我在 manifest 里加什么」——「permission denied」这种无信息文案在这里是
/// 把排障成本推给插件作者。
fn require_pick_permission(
    perm: &dyn PermissionScope,
    plugin_id: &str,
    api: &str,
) -> Result<(), String> {
    if super::check_permission(perm, plugin_id, PERMISSION_FS_PICK, api) {
        return Ok(());
    }
    Err(format!(
        "permission denied: manifest must declare '{PERMISSION_FS_PICK}' to use the system file picker ({api})"
    ))
}

/// 宿主平台标识（v38 `host-platform.platform`；无权限门——平台事实不是能力）
///
/// 端值**不由内核判定**：各端宿主实现 [`crate::host_api::ports::HostFactsPort`] 并
/// 装配期注入（桌面 `plugin/host_facts.rs` → `"desktop"`，移动
/// `plugin/host_ports.rs` → `"mobile"`），内核只透传端口取值——单形态收口
/// （2026-10-13，「桌面这样写、移动那样写就不是机制」收口）前这里是
/// `#[cfg(feature = "desktop-assembly")]` 编译期二选一。
/// 消费方是双端共享 wasm 产物（file-transfer 单产物）：它在**激活期**经此探测端值
/// 并在同一 trait 的双实现间分支；guest 侧对空/未知取值 fail-visible（显性报错
/// 不猜默认平台，未注入端事实时取到 `"unknown"`）。
pub(crate) fn platform_id(facts: &dyn crate::host_api::ports::HostFactsPort) -> String {
    facts.platform_id()
}

/// 系统多文件选择器 → string[] JSON（用户取消为空数组）
///
/// 选择器本体经 [`PlatformPickerPort`] 注入（桌面原生对话框 / 移动 SAF）；
/// 本函数只做共享机制：`fs:pick` 准入 → 选择结果授权校验 → JSON 序列化。
pub(crate) fn platform_pick_files(
    perm: &dyn PermissionScope,
    fs: &dyn FsAuthScope,
    picker: &dyn PlatformPickerPort,
    plugin_id: &str,
) -> Result<String, String> {
    require_pick_permission(perm, plugin_id, "host_platform_pick_files")?;
    let picked = sync_result(block_on_async(picker.pick_files()))?;
    let picked = authorize_picked(fs, plugin_id, "host_platform_pick_files", picked)?;
    serde_json::to_string(&picked).map_err(|e| format!("serialize picked files failed: {e}"))
}

/// 系统文件夹选择器（多选）→ string[] JSON；用户取消为空数组
///
/// 2026-10-13 功能级统一：原 `pick-folder`（单目录字符串）与桌面
/// `host-platform-desktop.pick-folders`（多目录 JSON）是同一功能的两种形状 →
/// 统一为本函数。移动端 SAF 目录树选择器为单选语义，返回 0/1 项。
/// 选择器本体同 [`platform_pick_files`]（端口注入，两端各自实现）。
pub(crate) fn platform_pick_folders(
    perm: &dyn PermissionScope,
    fs: &dyn FsAuthScope,
    picker: &dyn PlatformPickerPort,
    plugin_id: &str,
) -> Result<String, String> {
    require_pick_permission(perm, plugin_id, "host_platform_pick_folders")?;
    let picked = sync_result(block_on_async(picker.pick_folders()))?;
    let picked = authorize_picked(fs, plugin_id, "host_platform_pick_folders", picked)?;
    serde_json::to_string(&picked).map_err(|e| format!("serialize picked folders failed: {e}"))
}

/// 选择结果的授权校验（`fs:pick` 契约第二段）
///
/// - **空选择**（用户取消）→ 直接放行：取消不是「拒绝授权」，不该多弹一个框；
/// - **命中已授权目录** → 静默放行（`authorize_picked` 内部按第一、二层判）；
/// - **未授权** → 弹一次框；拒绝 / 超时 / 无弹窗通道 → `Err`，**一个路径都不回传**
///   （回传空数组会让插件把「被拒」读成「用户没选文件」，静默丢数据）。
fn authorize_picked(
    fs: &dyn FsAuthScope,
    plugin_id: &str,
    api: &str,
    picked: Vec<String>,
) -> Result<Vec<String>, String> {
    if picked.is_empty() {
        return Ok(picked);
    }
    let checker: Arc<FsAuthChecker> = fs.fs_auth_checker();
    if block_on_async(checker.authorize_picked(plugin_id, &picked)) {
        return Ok(picked);
    }
    tracing::warn!(
        plugin_id = %plugin_id,
        api = %api,
        picked_count = picked.len(),
        "platform pick: selection not authorized (denied or timed out)"
    );
    Err(format!(
        "{api}: picked paths were not authorized (user denied or the request timed out); no path returned"
    ))
}

fn sync_result<T>(r: crate::Result<T>) -> Result<T, String> {
    r.map_err(|e| e.to_string())
}

// v36 交集切片：platform 桌面扩展三函数（wsl-distros /
// local-ipv4-addresses / reveal-in-dir）已拆入 `host-platform-desktop` 并迁宿主
// `src-tauri/src/plugin/platform.rs`（路径 B：域函数 + 单测随域走宿主；内核不再
// 持有桌面平台依赖 `local_ip_address` / `system::wsl`）。桌面原
// `host-platform-desktop.pick-folders` 已随 2026-10-13 功能级统一
// 并入本文件 [`platform_pick_folders`]。**桌面对话框本体**同日起改由宿主
// `src-tauri/src/plugin/platform_picker.rs` 经 [`PlatformPickerPort`] 注入
// （内核不再持 `tauri-plugin-dialog` 用法）。

// ==================== Tests ====================

#[cfg(test)]
#[path = "../tests/host_api/platform/tests.rs"]
mod tests;
