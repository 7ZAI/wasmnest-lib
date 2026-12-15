//! 配置域宿主实现（白名单配置读取）
//!
//! `config_get`（白名单校验 + 读取）供 core 绑定层
//! （`runtime/core_binding.rs` 的 `host-config` `Host` impl）调用。
//!
//! ## 白名单词汇为何是「内核并集」而非某端 SDK 枚举
//!
//! `host-config` 是 core.wit 的双端全等 interface，其 `Host` impl 收进单份 core 绑定
//! 后，实现体不能再引某端 SDK 类型——两端 `ConfigKey` 枚举**实质不同**（桌面含
//! `network.port` / `home_dir` / `os.platform` + 两项 TTL；移动是
//! `app.downloads-dir` / `system.time_ms`），不是同一形状的两个副本。
//!
//! 故本模块持**并集词汇**：跨端项（时间 / 平台 / TTL）内核直算；端专属项
//! （`network.port` 需入站服务器运行态、`app.downloads-dir` 需移动 SAF 路径）
//! 经宿主注入的端口取（`network.port` → [`HostFactsPort`]；`app.downloads-dir` →
//! [`HostEnginePorts`]），**未注入即 fail-visible 报错**而不是静默返回空值——
//! 断链必须可见。
//!
//! 注意：并集意味着「某端插件可读到另一端的键」，这是词汇可用性的放宽而非
//! 数据泄露面（各端键取的都是本端事实，缺失键按端口缺省 fail-visible）。

#[cfg(test)]
use crate::host_api::context::WasmHostContext;
use crate::host_api::ports::{HostEnginePorts, HostFactsPort};

/// 配置项白名单（双端并集词汇，内核自持）
///
/// 变体即 wire 字符串，新增项必须在 [`config_get`] 的 match 里补实现（编译器兜底）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKey {
    /// HTTP 面服务器实际运行端口（端口冲突时返回重新分配后的值）——桌面专属
    NetworkPort,
    /// WebSocket 面实际运行端口（独立监听端口）——桌面专属
    NetworkWsPort,
    /// 用户主目录绝对路径
    HomeDir,
    /// 宿主当前 Unix 毫秒时间戳（wasm32-unknown-unknown 无系统时钟）
    CurrentTimeMs,
    /// 宿主操作系统平台（`std::env::consts::OS`）
    OsPlatform,
    /// 配对码有效期（秒，十进制字符串）
    PairingCodeTtl,
    /// QR token 有效期（秒，十进制字符串）
    QrTokenTtl,
    /// 应用下载目录绝对路径（移动专属）
    AppDownloadsDir,
}

impl ConfigKey {
    /// wire 字符串 → 枚举（白名单校验）
    pub fn from_str(key: &str) -> Option<Self> {
        Some(match key {
            "network.port" => Self::NetworkPort,
            "network.ws-port" => Self::NetworkWsPort,
            "home_dir" => Self::HomeDir,
            "system.time_ms" => Self::CurrentTimeMs,
            "os.platform" => Self::OsPlatform,
            "pairing_code_ttl" => Self::PairingCodeTtl,
            "qr_token_ttl" => Self::QrTokenTtl,
            "app.downloads_dir" => Self::AppDownloadsDir,
            _ => return None,
        })
    }
}

/// 配对码有效期缺省值（与宿主命令面 `get_pairing_code_ttl` 同源常量）
const DEFAULT_PAIRING_CODE_TTL_SECS: u64 = wasmnest_base::constants::PAIRING_CODE_TTL_SECS;
/// QR token 有效期缺省值（宿主命令面 `get_qr_token_ttl` 的 300，两处同值）
const DEFAULT_QR_TOKEN_TTL_SECS: u64 = 300;

/// 读取宿主配置项（白名单 = [`ConfigKey`] 并集词汇）
///
/// `from_str` 过滤非法 key，value match 穷尽所有变体 —— 新增配置项时
/// 编译器强制补实现，结构性杜绝"白名单声明了但实现缺失"的漂移。
pub(crate) fn config_get(
    settings: &dyn wasmnest_host_api_core::settings::SettingsStore,
    ports: &dyn HostEnginePorts,
    facts: &dyn HostFactsPort,
    plugin_id: &str,
    key: &str,
) -> Result<Option<String>, String> {
    // 白名单校验：仅接受 ConfigKey 枚举覆盖的 key
    let Some(config_key) = ConfigKey::from_str(key) else {
        tracing::warn!(plugin_id = %plugin_id, key = %key, "host_config_get: key not in whitelist");
        return Err(format!("key not in whitelist: {}", key));
    };

    // 穷尽 match：新增 ConfigKey 变体必须在此补实现（编译错误兜底）
    let value = match config_key {
        // `network.port` 是**入站服务器宿主**的运行态事实。取不到实际端口（服务器
        // 未启动 / 本端无入站服务器 / 宿主未注入端事实）时报错而非回退配置默认值
        // ——回退会让插件拿到一个看似合法实则连不上的端口，排查成本远高于一次显
        // 式失败。端读取实现住各端宿主（桌面 ServerSupervisor / 移动无此物）。
        ConfigKey::NetworkPort => facts
            .inbound_server_port()
            .map_err(|e| format!("{e} (plugin {plugin_id})"))?,
        // WS 面独立监听端口（与 HTTP 面各自一个）：插件按它拼 `ws://` 地址。
        // 取不到时与 `network.port` 同口径 fail-visible，不回落配置默认值。
        ConfigKey::NetworkWsPort => facts
            .inbound_ws_port()
            .map_err(|e| format!("{e} (plugin {plugin_id})"))?,
        ConfigKey::HomeDir => match dirs::home_dir() {
            Some(dir) => dir.to_string_lossy().to_string(),
            None => {
                tracing::error!(plugin_id = %plugin_id, "host_config_get: home_dir not available");
                return Err("home_dir not available".to_string());
            }
        },
        ConfigKey::CurrentTimeMs => {
            // wasm32-unknown-unknown 无系统时钟（SystemTime/Instant 均 panic），
            // 插件经此获取真实时间（Unix 毫秒）
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis().to_string())
                .map_err(|e| format!("system time unavailable: {}", e))?
        }
        ConfigKey::OsPlatform => {
            // 插件侧 wasm32-unknown-unknown 无法感知宿主 OS，经此获取平台名
            // （std::env::consts::OS：windows / linux / macos / …）
            std::env::consts::OS.to_string()
        }
        // 认证域两项有效期的**读侧**（写侧走 host-auth `auth-setting-set`，
        // 键白名单同这两键）。真源是宿主 `settings` 表；缺失 / 非法 / 不可读时
        // 回退默认值而非报错——与宿主命令面（`get_pairing_code_ttl` /
        // `get_qr_token_ttl`）同口径，保证设置分组回显与宿主行为一致。
        ConfigKey::PairingCodeTtl => {
            return auth_setting_seconds(
                settings,
                "pairing_code_ttl",
                DEFAULT_PAIRING_CODE_TTL_SECS,
            )
        }
        ConfigKey::QrTokenTtl => {
            return auth_setting_seconds(settings, "qr_token_ttl", DEFAULT_QR_TOKEN_TTL_SECS)
        }
        // 下载目录是**移动宿主**的 SAF 路径事实（Android 外部私有目录），桌面无
        // 对应物；未注入即 fail-visible。
        ConfigKey::AppDownloadsDir => {
            let dir = ports.app_downloads_dir().ok_or_else(|| {
                format!(
                    "app.downloads_dir unavailable: host injected no downloads dir (plugin {})",
                    plugin_id
                )
            })?;
            dir
        }
    };

    Ok(Some(value))
}

/// 读认证域设置项（`settings` 表）→ 十进制秒数字符串；缺失 / 非法回退默认值
fn auth_setting_seconds(
    settings: &dyn wasmnest_host_api_core::settings::SettingsStore,
    key: &str,
    default: u64,
) -> Result<Option<String>, String> {
    let stored = settings
        .get_setting(key)
        .map_err(|e| format!("database error: {}", e))?;
    let seconds = stored
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default);
    Ok(Some(seconds.to_string()))
}

// ==================== Tests ====================

#[cfg(test)]
#[path = "../tests/host_api/config/tests.rs"]
mod tests;
