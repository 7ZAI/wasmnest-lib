//! 插件权限审批与内容钉扎
//!
//! 插件权限审批与内容钉扎（content pinning）：
//!
//! - 权限门禁：生效权限 = 用户批准的权限 ∩ manifest 请求的权限
//!   （`effective_permissions`），杜绝「manifest 声明即信任」的自动全量授权
//! - 哈希钉扎：批准时对插件目录全部文件计算 SHA-256，激活时重算校验。
//!   插件文件在批准后被替换（冒名顶替的在位攻击）→ 哈希不匹配 →
//!   批准自动撤销，必须重新人工审批
//!
//! 信任边界：内置插件（桌面 resources 随包 / 移动 APK assets）属于
//! 应用构建信任域，视为已批准（`trusted=true` 直接放行）；
//! 用户安装的插件必须经过本模块审批后才能激活。
//!
//! 持久化：`plugin_storage` 表 `__system__` 空间 `plugin_approvals` key，
//! 与激活状态持久化（storage.rs ACTIVATION_STATE_KEY）同一模式。

use crate::storage::PluginStorage;
use crate::AppError;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

/// 审批记录存储 key（系统级 plugin_id 空间下）
pub const APPROVAL_STORAGE_KEY: &str = "plugin_approvals";

/// 系统级 plugin_id（与 storage.rs SYSTEM_PLUGIN_ID 同值，避免数据混入插件空间）
const SYSTEM_PLUGIN_ID: &str = "__system__";

/// 单条插件审批记录
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PluginApproval {
    /// 用户批准时同意的权限列表（生效权限 = 该列表 ∩ manifest 请求）
    pub approved_permissions: Vec<String>,
    /// 批准时插件目录内容 SHA-256（激活时校验，防批准后替换）
    pub content_hash: String,
    /// 批准时的插件版本
    pub version: String,
    /// 批准时间（RFC3339）
    pub approved_at: String,
}

/// 审批校验结果
#[derive(Debug, Clone, PartialEq)]
pub enum ApprovalStatus {
    /// 已批准且内容哈希一致
    Approved,
    /// 无审批记录（或权限集合为空）
    Pending,
    /// 有审批记录但内容哈希不匹配（文件被替换，需重新批准）
    HashMismatch,
}

/// 审批存储：基于 PluginStorage 的 JSON map（plugin_id → PluginApproval）
pub struct PluginApprovalStore {
    storage: Arc<PluginStorage>,
}

impl PluginApprovalStore {
    pub fn new(storage: Arc<PluginStorage>) -> Self {
        Self { storage }
    }

    /// 加载全部审批记录（无记录 → 空 map；**损坏 → 删除坏行并回落空 map**）
    ///
    /// 损坏不可恢复会让后续 approve/revoke 全部失败直到手工清 key（早年实测形态：
    /// 日志说 resetting 实际没 reset）。这里真正落盘重置：删掉坏行，下次
    /// `get` / `approve` 从干净状态继续，并且复位动作本身不阻断本次加载。
    pub async fn load_all(&self) -> crate::Result<HashMap<String, PluginApproval>> {
        match self
            .storage
            .get(SYSTEM_PLUGIN_ID, APPROVAL_STORAGE_KEY)
            .await?
        {
            Some(value) => match serde_json::from_value::<HashMap<String, PluginApproval>>(value) {
                Ok(map) => Ok(map),
                Err(e) => {
                    tracing::warn!(error = %e, "Failed to parse plugin approvals; resetting stored approvals");
                    // 尽力而为清除坏行；失败仅记 warn（下次触发会再次尝试重置）
                    if let Err(clear_err) = self
                        .storage
                        .delete(SYSTEM_PLUGIN_ID, APPROVAL_STORAGE_KEY)
                        .await
                    {
                        tracing::warn!(error = %clear_err, "Failed to clear corrupted plugin approvals");
                    }
                    Ok(HashMap::new())
                }
            },
            None => Ok(HashMap::new()),
        }
    }

    /// 保存全部审批记录
    pub async fn save_all(&self, map: &HashMap<String, PluginApproval>) -> crate::Result<()> {
        let value = serde_json::to_value(map)?;
        self.storage
            .set(SYSTEM_PLUGIN_ID, APPROVAL_STORAGE_KEY, value)
            .await
    }

    /// 读取单个插件审批记录
    pub async fn get(&self, plugin_id: &str) -> crate::Result<Option<PluginApproval>> {
        Ok(self.load_all().await?.remove(plugin_id))
    }

    /// 记录/更新审批（覆盖式：以本次批准的权限集合为准）
    ///
    /// **原子读-改-写**：读 map → 插入 → 写回 全程在同一 DB 锁内完成，
    /// 并发 approve/revoke（多实例各自构造的 `PluginApprovalStore` 共享同一
    /// `Arc<PluginStorage>`）不再互相覆盖——先前的「load_all → save_all」两次
    /// 独立操作在并发交错下会丢掉其中一方的修改（revoke 丢失 = 过期授予存活）。
    pub async fn approve(
        &self,
        plugin_id: &str,
        approved_permissions: &[String],
        content_hash: &str,
        version: &str,
    ) -> crate::Result<()> {
        let plugin_id = plugin_id.to_string();
        let approved_permissions = approved_permissions.to_vec();
        let content_hash = content_hash.to_string();
        let version = version.to_string();
        self.storage
            .update(SYSTEM_PLUGIN_ID, APPROVAL_STORAGE_KEY, move |value| {
                let mut map = parse_approvals(value)?;
                map.insert(
                    plugin_id,
                    PluginApproval {
                        approved_permissions,
                        content_hash,
                        version,
                        approved_at: chrono::Utc::now().to_rfc3339(),
                    },
                );
                Ok(serde_json::to_value(map)?)
            })
            .await
    }

    /// 仅替换既有审批记录的 `content_hash`，保留权限集 / 版本 / 批准时间
    ///
    /// 供端侧哈希算法迁移使用：迁移不是一次新的用户批准，`approved_at` 必须保持
    /// 原值（否则审计时间会被刷新成迁移当天）。返回 `false` = 该插件没有审批记录
    /// （调用方视作无需迁移）；写库失败返回错误，由调用方决定是否重试。
    pub async fn migrate_hash(&self, plugin_id: &str, content_hash: &str) -> crate::Result<bool> {
        let plugin_id = plugin_id.to_string();
        let content_hash = content_hash.to_string();
        let found = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let found_in_update = Arc::clone(&found);
        self.storage
            .update(SYSTEM_PLUGIN_ID, APPROVAL_STORAGE_KEY, move |value| {
                let mut map = parse_approvals(value)?;
                if let Some(approval) = map.get_mut(&plugin_id) {
                    approval.content_hash = content_hash;
                    found_in_update.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                Ok(serde_json::to_value(map)?)
            })
            .await?;
        Ok(found.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// 撤销审批（哈希不匹配 / 卸载时调用）；同样走原子读-改-写
    pub async fn revoke(&self, plugin_id: &str) -> crate::Result<()> {
        let plugin_id = plugin_id.to_string();
        self.storage
            .update(SYSTEM_PLUGIN_ID, APPROVAL_STORAGE_KEY, move |value| {
                let mut map = parse_approvals(value)?;
                map.remove(&plugin_id);
                Ok(serde_json::to_value(map)?)
            })
            .await
    }
}

/// 从存储值解析审批 map；损坏/缺失统一回落到空 map（配合 reset 语义：
/// 写路径遇到坏数据也不致永败，而是以空 map 为基线继续）
fn parse_approvals(
    value: Option<serde_json::Value>,
) -> crate::Result<HashMap<String, PluginApproval>> {
    match value {
        Some(v) => serde_json::from_value(v).map_err(|e| {
            tracing::warn!(error = %e, "Failed to parse plugin approvals; continuing with empty map");
            crate::AppError::Plugin(format!("Invalid plugin approvals: {}", e))
        }),
        None => Ok(HashMap::new()),
    }
}

// 哈希排除的运行时数据文件（非安装内容）：**根级**私有 SQLite 库及其边车文件
//
// 插件私有 SQLite 库位于插件安装目录内（`app_data/plugins/<id>/plugin.db`，
// 见 `host_api::context` 的私有库路径装配与移动侧 `plugin_db` 布局），批准之后
// 运行期会持续变化；把它计入哈希会让「批准 → 启用 → 停用 → 再启用」每次都
// 判成 HashMismatch 并撤销批准，插件再也起不来。排除的只是**数据面**：
// plugin.json / index.js / *.wasm 等代码面仍在哈希内，替换代码依然会被抓住。
//
// 排除规则按**根相对路径**精确匹配：`rel == "plugin.db"` 或
// `rel.starts_with("plugin.db-")`——只有根级的库与边车文件豁免，
// `assets/plugin.db*` 等嵌套同名文件仍参与哈希（过宽的裸文件名匹配会让
// 深层数据文件在审批后改动而不失效钉扎）。

/// 计算插件目录内容 SHA-256（相对路径排序 + 长度前缀帧）
///
/// 覆盖目录下全部文件（含 plugin.json / wasm / js 产物），任一文件被替换都会
/// 导致哈希变化；根级运行时数据文件按上述规则排除。拒绝含符号链接的目录
/// （fail-closed）。哈希帧带文件计数与每字段长度前缀，
/// 内容含 NUL 也不产生帧歧义。
pub fn compute_dir_hash(dir: &Path) -> crate::Result<String> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();

    fn collect(dir: &Path, base: &Path, files: &mut Vec<(String, Vec<u8>)>) -> crate::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .map_err(|e| AppError::Plugin(format!("Hash path strip failed: {}", e)))?
                .to_string_lossy()
                .to_string();
            // lstat 语义（entry.file_type() 不跟随符号链接）：插件目录里的
            // symlink 一律拒绝——跟随它可读取/哈希插件根外文件、链接环可致递归
            // 栈溢出 DoS；钉扎语义要求哈希覆盖的正是目录树本身
            let file_type = entry.file_type().map_err(|e| {
                AppError::Plugin(format!("Failed to stat '{}' for hashing: {}", rel, e))
            })?;
            if file_type.is_symlink() {
                return Err(AppError::Plugin(format!(
                    "Plugin directory contains symlink '{}'; symbolic links are not allowed in pinned content (approval blocked)",
                    rel
                )));
            }
            if file_type.is_dir() {
                collect(&path, base, files)?;
            } else if file_type.is_file() {
                // 排除规则按**根相对路径**精确匹配：只豁免根级的私有库
                // 及其 SQLite 边车文件；`assets/plugin.db*` 等嵌套同名文件仍参与哈希
                let excluded = rel == "plugin.db" || rel.starts_with("plugin.db-");
                if excluded {
                    continue;
                }
                let content = std::fs::read(&path).map_err(|e| {
                    AppError::Plugin(format!("Failed to read '{}' for hashing: {}", rel, e))
                })?;
                files.push((rel, content));
            }
        }
        Ok(())
    }
    collect(dir, dir, &mut files)?;

    // 相对路径排序，保证遍历顺序稳定（文件系统枚举顺序不保证）
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    // 防哈希帧歧义：文件计数 + 每字段 u64 LE 长度前缀，字段间不再依赖
    // NUL 分隔——内容含 NUL 时「rel+[0]+content+[0]」可能使不同文件集产出相同
    // 摘要（在位替换攻击可保持哈希不变）。旧版钉扎摘要格式已变，存量已批准
    // 插件需重新审批（fail-visible，不静默沿用旧摘要）。
    hasher.update((files.len() as u64).to_le_bytes());
    for (rel, content) in &files {
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update((content.len() as u64).to_le_bytes());
        hasher.update(content);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// 计算生效权限集：用户批准 ∩ manifest 请求
///
/// `trusted=true`（内置插件）时直接全量返回请求权限。
///
/// **没有任何恒授予的特例**：`storage` 曾在旧形态下被无条件塞进结果集，
/// 使「manifest 声明即信任」退化为「不声明也有」（已在
/// `PermissionManager::grant_permissions` 取消默认位，本处是同一决策的收尾）。
pub fn effective_permissions(
    requested: &[String],
    approval: Option<&PluginApproval>,
    trusted: bool,
) -> HashSet<String> {
    if trusted {
        return requested.iter().cloned().collect();
    }
    match approval {
        Some(appr) => {
            let approved: HashSet<&str> = appr
                .approved_permissions
                .iter()
                .map(|s| s.as_str())
                .collect();
            requested
                .iter()
                .filter(|p| approved.contains(p.as_str()))
                .cloned()
                .collect()
        }
        None => HashSet::new(),
    }
}

/// 过滤出 SDK 词汇表内的权限（保持声明顺序、去重）
///
/// 审批记录里存的必须是「真能生效的位」——把词汇表外的装饰声明也写进批准清单，
/// 会让用户看到的批准集与实际生效集不一致（授权时仍会被 `PermissionManager`
/// 过滤掉），弹层就成了假账。词汇真源是 SDK 的 [`VALID_PERMISSIONS`]。
///
/// [`VALID_PERMISSIONS`]: crate::permission::VALID_PERMISSIONS
pub fn known_permissions(requested: &[String]) -> Vec<String> {
    let valid: HashSet<&str> = crate::permission::VALID_PERMISSIONS
        .iter()
        .copied()
        .collect();
    let mut seen: HashSet<&str> = HashSet::new();
    requested
        .iter()
        .filter(|p| valid.contains(p.as_str()))
        .filter(|p| seen.insert(p.as_str()))
        .cloned()
        .collect()
}

/// 校验审批状态：哈希钉扎检查
///
/// 返回 (status, 当前目录哈希)。Pending / HashMismatch 均表示
/// 插件不可按既有审批激活，调用方应要求重新人工批准。
pub fn verify_approval(
    approval: Option<&PluginApproval>,
    dir: &Path,
) -> crate::Result<(ApprovalStatus, String)> {
    let current_hash = compute_dir_hash(dir)?;
    let status = match approval {
        None => ApprovalStatus::Pending,
        Some(appr) => {
            if appr.approved_permissions.is_empty() {
                // 空权限集 = 从未批准任何权限（文档口径：Pending）——把零权限审批
                // 当有效授权会让调用方拿着空集继续（fail-visible）
                ApprovalStatus::Pending
            } else if appr.content_hash == current_hash {
                ApprovalStatus::Approved
            } else {
                ApprovalStatus::HashMismatch
            }
        }
    };
    Ok((status, current_hash))
}

// 权限词汇漂移锁测试的样本词汇 = 桌面 SDK 词表（process:run 等）——移动形态
// 词表为 SDK 子集（fork 测试样本用 bus/mdns），测试面按形态分叉；
// 移动测试面等价形态见 fork security/approval.rs tests，随收口对齐）
#[cfg(all(test, feature = "desktop-assembly"))]
#[path = "../tests/security/approval/tests.rs"]
mod tests;
