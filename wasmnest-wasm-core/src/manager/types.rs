//! Plugin Types (Host)
//!
//! 桌面端插件类型 — 仅保留桌面端特有的内部模型
//! 共享类型（PluginManifest, PluginContributes, PluginState 等）迁移到 wasmnest-plugin-api

// 中性词汇：机制层不再按形态引用 SDK——清单/状态/类型词汇
// 统一取自 crate::manifest（超集；双端绑定层转换）
use crate::manifest::{PluginContributes, PluginKind, PluginManifest, PluginState, PluginType};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::path::Path;

/// 已加载插件的内部表示
#[derive(Clone)]
pub struct LoadedPlugin {
    pub manifest: PluginManifest,
    pub state: PluginState,
    pub extension_path: String,
    pub activated_at: Option<DateTime<Utc>>,
    /// 插件来源：静态注册或文件扫描
    pub source: PluginSource,
}

/// 插件来源
///
/// **只描述 WASM 应用插件**（随包内置 / 用户 zip 安装 / 纯前端 TS-only）。
/// 原 `StaticRegistry`（静态 Rust 插件，inventory 注册）已于 2026-12-04 整面退役
/// ——该面在桌面二进制里既无生产者也无加载路径，且与 WASM 插件的
/// 插件模型不同构。将来的「Rust 扩展插件」是**另一套机制**，不复用本枚举。
#[derive(Debug, Clone, PartialEq)]
pub enum PluginSource {
    /// 文件系统扫描的 TS-only 插件
    FileScan,
    /// WASM 模块加载的 Rust+TS 插件
    Wasm,
    /// 用户从 zip 安装的插件（位于 app_data_dir/plugins，可卸载）
    UserInstalled,
}

impl PluginSource {
    /// 序列化为前端友好字符串
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FileScan => "scanned",
            Self::Wasm => "wasm",
            Self::UserInstalled => "user-installed",
        }
    }

    /// 插件是否携带 WASM 后端（需要执行 guest 生命周期回调）。
    ///
    /// 内置 wasm 插件恒真；用户 zip 安装（`UserInstalled`）仅当 manifest 声明
    /// `rust_library` 时有 wasm 实例。区分意义：激活/停用/热重载的 guest 调用
    /// 必须以「有实例」为准，否则用户安装的 full 形态插件会在**未运行 guest
    /// activate** 的实例上执行命令——guest 侧 OnceLock 激活态（数据目录等）
    /// 永不初始化，典型报错 `activate incomplete`（agent-hub 复现）。
    /// 纯前端（frontend）用户插件无实例，维持原语义（跳过 guest 生命周期）。
    pub fn has_wasm_backend(&self, rust_library: &str) -> bool {
        match self {
            Self::Wasm => true,
            Self::UserInstalled => !rust_library.is_empty(),
            Self::FileScan => false,
        }
    }
}

/// 插件信息（返回给前端的精简版本）
///
/// 从 wasmnest_plugin_api::PluginInfo 扩展，添加宿主特有字段
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostPluginInfo {
    pub id: String,
    pub name: String,
    /// 本地化展示名（manifest `nameI18n` 原样透传；缺省不写入前端投影）
    ///
    /// 宿主壳按当前语言选择展示名；本字段不参与任何寻址 / 匹配。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub name_i18n: BTreeMap<String, String>,
    pub version: String,
    pub description: String,
    pub author: String,
    pub main: String,
    pub plugin_type: PluginType,
    /// 装配角色（L1 基础服务 / L2 内部业务 / L3 应用）；缺省 = L3
    #[serde(default)]
    pub kind: PluginKind,
    /// 运行期传输租约声明（manifest `backgroundTransport`，桌面服务端型应用）
    ///
    /// `true` = 应用运行期间持有 `net.transport`（界面挂载不再是其生死开关）；
    /// 宿主编排层据此在启动成功后 acquire、停用时由生命周期统一回收。
    /// 缺省 `false` 不写入前端投影（与既有 wire 形状逐字一致）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub background_transport: bool,
    /// 应用更新源声明（manifest `update` 原样透传；缺省 = 不参与更新检查）
    ///
    /// 宿主壳据此决定是否给该应用渲染「检查更新」入口。缺省不写入前端投影
    /// （与既有 wire 形状逐字一致）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<wasmnest_app_update::PluginUpdateDecl>,
    /// WASM 模块文件名（携带 wasm 后端的形态使用：backend / full；键名暂保留历史拼写）
    pub rust_library: String,
    pub permissions: Vec<String>,
    pub state: PluginState,
    pub extension_path: String,
    pub contributes: PluginContributes,
    /// 插件图标（manifest.icon 透传，可为空）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// 插件来源
    pub source: String,
    /// 插件目录总大小（字节）
    pub size_bytes: u64,
    /// 安装时间（unix 毫秒，plugin.json mtime）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_at: Option<i64>,
}

/// `skip_serializing_if` 辅助：默认 `false` 的机制位不写入前端投影
fn is_false(value: &bool) -> bool {
    !*value
}

impl From<&LoadedPlugin> for HostPluginInfo {
    fn from(p: &LoadedPlugin) -> Self {
        HostPluginInfo {
            id: p.manifest.id.clone(),
            name: p.manifest.name.clone(),
            name_i18n: p.manifest.name_i18n.clone(),
            version: p.manifest.version.clone(),
            description: p.manifest.description.clone(),
            author: p.manifest.author.clone(),
            main: p.manifest.main.clone(),
            plugin_type: p.manifest.plugin_type.clone(),
            kind: p.manifest.kind,
            background_transport: p.manifest.background_transport,
            update: p.manifest.update.clone(),
            rust_library: p.manifest.rust_library.clone(),
            permissions: p.manifest.permissions.clone(),
            state: p.state.clone(),
            extension_path: p.extension_path.clone(),
            contributes: p.manifest.contributes.clone(),
            icon: p.manifest.icon.clone(),
            source: p.source.as_str().to_string(),
            size_bytes: dir_size(Path::new(&p.extension_path)),
            installed_at: manifest_installed_at(&p.extension_path),
        }
    }
}

/// 递归计算目录总大小（字节），路径不存在或不可读时返回 0
fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            match entry.file_type() {
                Ok(ft) if ft.is_file() => {
                    total += entry.metadata().map(|m| m.len()).unwrap_or(0);
                }
                Ok(ft) if ft.is_dir() => {
                    total += dir_size(&entry.path());
                }
                _ => {}
            }
        }
    }
    total
}

/// 以 plugin.json 的 mtime 近似安装时间（unix 毫秒）
fn manifest_installed_at(extension_path: &str) -> Option<i64> {
    let manifest_path = Path::new(extension_path).join("plugin.json");
    std::fs::metadata(manifest_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_millis() as i64)
        })
}

// ==================== Tests ====================

#[cfg(test)]
#[path = "../tests/manager/types/tests.rs"]
mod tests;

// ==================== 移动装配面事件（fork 迁入） ====================

/// 插件生命周期事件（常编译：中性纯枚举——移动装配面
/// `dispatch_lifecycle_event` 消费；桌面无消费方但保持编译，不留形态分叉）
///
/// 统一的事件枚举，供 PluginManager::dispatch_lifecycle_event() 使用。
/// 每个变体携带触发点传入的上下文数据。
#[derive(Debug, Clone)]
pub enum PluginLifecycleEvent {
    AppStartup,
    AppShutdown,
    AuthSuccess,
    Disconnect { reason: String },
    SessionCreated { session_id: String },
    SessionStopped { session_id: String },
}

impl PluginLifecycleEvent {
    /// 返回声明字段名（用于 is_declared 检查）
    pub fn name(&self) -> &'static str {
        match self {
            Self::AppStartup => "onStartup",
            Self::AppShutdown => "onShutdown",
            Self::AuthSuccess => "onAuthSuccess",
            Self::Disconnect { .. } => "onDisconnect",
            Self::SessionCreated { .. } => "onSessionCreated",
            Self::SessionStopped { .. } => "onSessionStopped",
        }
    }

    /// 返回前端 Tauri 事件名（不含 plugin:lifecycle: 前缀）
    pub fn tauri_event_name(&self) -> &'static str {
        match self {
            Self::AppStartup => "appStartup",
            Self::AppShutdown => "appShutdown",
            Self::AuthSuccess => "authSuccess",
            Self::Disconnect { .. } => "disconnect",
            Self::SessionCreated { .. } => "sessionCreated",
            Self::SessionStopped { .. } => "sessionStopped",
        }
    }

    /// 转为前端 Tauri 事件 payload
    pub fn to_payload(&self) -> serde_json::Value {
        match self {
            Self::AppStartup | Self::AppShutdown | Self::AuthSuccess => {
                serde_json::json!({})
            }
            Self::Disconnect { reason } => {
                serde_json::json!({ "reason": reason })
            }
            Self::SessionCreated { session_id } | Self::SessionStopped { session_id } => {
                serde_json::json!({ "sessionId": session_id })
            }
        }
    }
}
