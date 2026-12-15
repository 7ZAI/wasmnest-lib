//! 前端插件通道身份（frontend channel identity）
//!
//! Tauri 的 `#[tauri::command]` **拿不到调用者身份**：同一 webview 内宿主代码与全部插件前端
//! 代码同权，`plugin_*` 命令参数里的 `plugin_id` 因此是**自报值**——任一插件前端可直接
//! `invoke('plugin_storage_get', { pluginId: '受害者', key })` 读写他人存储。本模块给出一个
//! 可验证的身份面，形如「凭证 → 身份」的两级结构：
//!
//! - **loader 会话密钥**（宿主前端面凭证）：每个 webview 的每次页面加载**首个调用者生效**、
//!   只签发一次。宿主前端 bootstrap 在**导入任何插件模块之前**取得并保存在模块作用域变量里
//!   （不进全局、不进 storage）；插件代码开始运行时（其模块已被导入）密钥已被占位 → 取不到。
//!   页面加载时由宿主重置（[`crate::manager::host::PluginHost::reset_frontend_loader_session`]，
//!   挂在 Tauri 的 `on_page_load` 钩子），使 dev 下页面刷新可重新取得。
//! - **插件通道令牌**（插件面凭证）：[`FrontendChannelRegistry::issue_token`] 校验 loader 密钥与
//!   插件激活态后签发，**停用即回收**；令牌决定身份，命令参数里的 `plugin_id` 只作「目标」，
//!   两者不符即拒绝。
//!
//! **作用域按 webview（窗口）分区**（2026-09-26 修复多窗口互踩）：桌面端主窗口之外还有终端
//! 窗口等独立 `WebviewWindow`（各自完整加载前端、各自 bootstrap），而 `on_page_load` 对**每个**
//! webview 触发。凭证表若为全局单例，后加载窗口的页面加载会回收先加载窗口的 loader 密钥与
//! 全部插件令牌，而先加载窗口不会重新 bootstrap（它没重载）→ 其插件面命令全部被拒
//! （`缺少有效通道凭证`），实况表现为「打开终端窗口后，主窗口的会话操作报错」。因此每个
//! webview label 持有**独立凭证域**（loader 密钥 + 令牌表）：页面加载只重置自己那一域，
//! [`FrontendChannelRegistry::authorize`] 用调用方 webview label 定位域，跨窗口的凭证互相
//! 不可用。安全语义不降级：域内仍是「首个调用者生效」，且跨域不可解析（比全局表更严）。
//! 同 label 窗口重建会再次触发 `on_page_load` → 旧域先被重置，无陈旧凭证残留。
//!
//! 凭据本身是 256 位随机值，用 `==` 比较（非恒定时间）：攻击者本地无比较预言机，每次探测要
//! 走一次 IPC 往返（毫秒级），逐字节时序差异不可利用。
//!
//! **诚实边界（不宣称硬隔离）**：同 realm 的原型/时序篡改理论上仍可尝试窃取凭据或他人
//! context——这正是本票裁决 2 删掉 `sandbox: 'isolated'` 虚假承诺的原因。本模块关闭的是
//! 「一行 `invoke` 自报 plugin_id」这条通道，不是「前端与被审代码同权」这个事实。

use crate::AppError;
use std::collections::HashMap;
use std::sync::Mutex;

/// 凭据熵（字节）：loader 会话密钥与插件令牌同规格
const CREDENTIAL_BYTES: usize = 32;

/// 一次前端页面加载内有效的凭证集合（按 webview label 分区）
#[derive(Default)]
pub struct FrontendChannelRegistry {
    /// webview label → 该窗口的凭证域（loader 密钥 + 令牌表）。
    ///
    /// **单一把锁**建模整个凭证域（2026-10-03）：早先拆成三把独立
    /// `Mutex<HashMap>` 会让 `issue_token` 的「校验 loader 会话 → 写入令牌」
    /// 跨锁非原子（校验通过后 `reset()` 清域、随后过期凭据被插回 → 已过期的
    /// 通道令牌以陈旧身份存活）。合并后校验+写入在同一临界区，其它方法亦然。
    domains: Mutex<HashMap<String, WebviewDomain>>,
}

/// 单 webview 的凭证域：loader 会话密钥 + 令牌双向表
#[derive(Default)]
struct WebviewDomain {
    /// 该窗口当前页面加载的 loader 会话密钥（None = 尚未签发，等待其 bootstrap 取用）
    loader_session: Option<String>,
    /// 通道令牌 → 插件 id（`resolve` 主查表，令牌决定身份）
    tokens: HashMap<String, String>,
    /// 插件 id → 通道令牌（同域覆盖签发时回收旧令牌用）
    plugin_token: HashMap<String, String>,
}

/// 凭证解析出的身份
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelIdentity {
    /// 宿主前端（loader 会话密钥）：可操作任意插件目标
    Host,
    /// 某插件前端（通道令牌）
    Plugin(String),
}

impl FrontendChannelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 重置某 webview 的凭证域：该窗口的旧 loader 密钥与全部插件令牌一律失效
    ///
    /// 返回被回收的插件令牌数（日志用）。由该 webview 的页面加载钩子调用（dev 下页面刷新
    /// 需能重新取得宿主面凭证）；**其它 webview 的域不受影响**——这是多窗口互踩修复的关键：
    /// 终端窗口加载不再回收主窗口的凭证。
    pub fn reset(&self, webview_label: &str) -> usize {
        let mut domains = self.domains.lock().unwrap_or_else(|e| e.into_inner());
        let removed = domains.remove(webview_label);
        let had_session = removed
            .as_ref()
            .map(|d| d.loader_session.is_some())
            .unwrap_or(false);
        let revoked = removed.map(|d| d.tokens.len()).unwrap_or(0);
        tracing::debug!(
            webview = %webview_label,
            had_loader_session = had_session,
            revoked_tokens = revoked,
            "[PluginChannel] 前端通道会话已重置"
        );
        revoked
    }

    /// 签发某 webview 的 loader 会话密钥（宿主前端 bootstrap；**域内首个调用者生效**）
    pub fn issue_loader_session(&self, webview_label: &str) -> crate::Result<String> {
        let mut domains = self.domains.lock().unwrap_or_else(|e| e.into_inner());
        let domain = domains.entry(webview_label.to_string()).or_default();
        if domain.loader_session.is_some() {
            // 不返回既有密钥：重复取用只可能是插件前端在事后尝试自取
            return Err(AppError::Plugin(
                "frontend loader session already issued for this page load".to_string(),
            ));
        }
        let credential = generate_credential();
        domain.loader_session = Some(credential.clone());
        tracing::info!(
            webview = %webview_label,
            "[PluginChannel] 前端 loader 会话密钥已签发（宿主面凭证）"
        );
        Ok(credential)
    }

    /// 校验某 webview 的 loader 会话密钥
    pub fn verify_loader_session(&self, webview_label: &str, candidate: &str) -> bool {
        let domains = self.domains.lock().unwrap_or_else(|e| e.into_inner());
        matches!(
            domains.get(webview_label).and_then(|d| d.loader_session.as_deref()),
            Some(current) if current == candidate
        )
    }

    /// 为某 webview 的已激活插件签发通道令牌（覆盖同域旧令牌并回收）
    ///
    /// **校验与登记同临界区**：loader 会话校验通过到令牌写入之间
    /// 不再有 `reset()` / `revoke_plugin()` 插缝——夹缝期清掉的域不会被
    /// 过期令牌重新填满。
    pub fn issue_token(
        &self,
        webview_label: &str,
        loader_session: &str,
        plugin_id: &str,
    ) -> crate::Result<String> {
        let mut domains = self.domains.lock().unwrap_or_else(|e| e.into_inner());
        let domain = domains.entry(webview_label.to_string()).or_default();
        if domain.loader_session.as_deref() != Some(loader_session) {
            return Err(AppError::Plugin(
                "invalid frontend loader session credential".to_string(),
            ));
        }
        let token = generate_credential();
        // 先摘旧令牌、再登记新令牌（同一临界区内）
        if let Some(old) = domain
            .plugin_token
            .insert(plugin_id.to_string(), token.clone())
        {
            domain.tokens.remove(&old);
        }
        domain.tokens.insert(token.clone(), plugin_id.to_string());
        tracing::debug!(
            webview = %webview_label,
            plugin_id = %plugin_id,
            "[PluginChannel] 插件前端通道令牌已签发"
        );
        Ok(token)
    }

    /// 回收某插件在**所有 webview** 的通道令牌（停用 / 卸载）
    ///
    /// 插件可在多个窗口各有前端实例与各自令牌，停用必须全量回收——只清当前窗口会让
    /// 其它窗口的旧令牌继续解析出身份。
    pub fn revoke_plugin(&self, plugin_id: &str) {
        let mut domains = self.domains.lock().unwrap_or_else(|e| e.into_inner());
        let mut revoked = 0usize;
        for domain in domains.values_mut() {
            domain.tokens.retain(|_, pid| pid != plugin_id);
            if domain.plugin_token.remove(plugin_id).is_some() {
                revoked += 1;
            }
        }
        if revoked == 0 {
            return;
        }
        tracing::debug!(
            plugin_id = %plugin_id,
            webviews = revoked,
            "[PluginChannel] 插件前端通道令牌已回收"
        );
    }

    /// 解析某 webview 的凭证：插件令牌优先，其次 loader 会话密钥；都命不中返回 `None`
    pub fn resolve(&self, webview_label: &str, credential: &str) -> Option<ChannelIdentity> {
        if credential.is_empty() {
            return None;
        }
        let domains = self.domains.lock().unwrap_or_else(|e| e.into_inner());
        let domain = domains.get(webview_label)?;
        if let Some(plugin_id) = domain.tokens.get(credential) {
            return Some(ChannelIdentity::Plugin(plugin_id.clone()));
        }
        if domain.loader_session.as_deref() == Some(credential) {
            return Some(ChannelIdentity::Host);
        }
        None
    }

    /// 插件面命令的身份裁决（`webview_label` = 调用方所在窗口）
    ///
    /// - 宿主面凭证（loader 会话密钥）→ 放行任意目标（宿主配置页 / 宿主 `pluginInvoke` 的职权）；
    /// - 插件面令牌 → 目标必须等于令牌身份，否则拒绝；
    /// - 凭证无效 / 属于其它窗口的域 → 拒绝（**fail-closed**，绝不落回「按参数 plugin_id 放行」）。
    pub fn authorize(
        &self,
        webview_label: &str,
        target_plugin_id: &str,
        credential: &str,
    ) -> crate::Result<()> {
        match self.resolve(webview_label, credential) {
            Some(ChannelIdentity::Host) => Ok(()),
            Some(ChannelIdentity::Plugin(caller)) => {
                if caller == target_plugin_id {
                    Ok(())
                } else {
                    tracing::warn!(
                        webview = %webview_label,
                        plugin_id = %target_plugin_id,
                        caller = %caller,
                        "[PluginChannel] 插件前端跨插件调用被拒绝"
                    );
                    Err(AppError::Plugin(format!(
                        "Plugin '{}' may not act as plugin '{}'",
                        caller, target_plugin_id
                    )))
                }
            }
            None => {
                tracing::warn!(
                    webview = %webview_label,
                    plugin_id = %target_plugin_id,
                    "[PluginChannel] 缺少有效通道凭证，插件面命令被拒绝"
                );
                Err(AppError::Plugin(format!(
                    "Missing or invalid channel credential for plugin '{}'",
                    target_plugin_id
                )))
            }
        }
    }

    /// 宿主面命令的身份门（方案 A：管理类命令只认宿主前端凭证）
    ///
    /// 与 [`Self::authorize`] 的差别：插件面令牌（即使目标是自己）也一律拒绝——
    /// 激活 / 停用 / 安装 / 卸载 / 审批是宿主职权，插件前端不得自启停或互相操纵。
    /// 门禁失败 fail-visible：错误信息点名命令与缺口（缺凭证 / 凭证非宿主面）。
    pub fn require_host_identity(
        &self,
        webview_label: &str,
        credential: &str,
        command: &str,
    ) -> crate::Result<()> {
        if self.resolve(webview_label, credential) == Some(ChannelIdentity::Host) {
            return Ok(());
        }
        tracing::warn!(
            webview = %webview_label,
            command = %command,
            "[PluginChannel] 非宿主面凭证，宿主面命令被拒绝"
        );
        Err(AppError::Plugin(format!(
            "command '{command}' requires the host frontend credential (loader session); plugin-frontend tokens are not accepted"
        )))
    }
}

/// 生成 32 字节随机凭据（小写十六进制）
fn generate_credential() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; CREDENTIAL_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
#[path = "../tests/security/frontend_channel/tests.rs"]
mod tests;
