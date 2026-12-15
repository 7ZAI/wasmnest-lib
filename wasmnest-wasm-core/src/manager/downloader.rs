//! Plugin Downloader / Installer
//!
//! 插件包（zip）本地安装：选择安装包 → 经注入的归档读取端口读取 manifest 并
//! 展开（体积/条目上限、路径穿越与符号链接拒绝由适配器负责）→ manifest/身份校验
//! → wasm 存在性与内容摘要校验 → 写来源标记 → 移动到用户插件目录
//! （app_data_dir/plugins）
//!
//! 核心只做安装语义裁决（manifest/身份/摘要/审批/生命周期/数据保留），不链接
//! 压缩包驱动；具体归档实现由宿主装配时经 [`PluginArchiveReader`] 注入。
//!
//! 分发单元为单个 zip（内含 plugin.json、index.js 与可选的 .wasm），与
//! scripts/package-plugins.mjs 产物（dist/plugin-packages/<target>/<id>.zip）一致。
//! 与移动端 downloader.rs 同形：`rust_library` 声明的 wasm 文件必须存在，
//! manifest 声明 `wasm_hash` 时再比对 SHA-256（缺省空串 = 发布者未声明，跳过）。
//!
//! 升级安装（`upgrade_from_file`）：同 id 已装时替换目录内容，仅保留插件私有库
//! （`plugin.db` 家族）。所有安全门禁（manifest/身份/路径/摘要/platform）在升级
//! 路径同样生效——升级只放宽「同 id 覆盖」这一条，其余裁决与首装完全一致。
//!
//! 归位说明：本模块是 core-plugin-manager 的**安装**职责，
//! 已自 `plugin/downloader.rs` 迁到 `plugin/manager/`，引用路径同步为
//! `crate::manager::downloader`。

use crate::manager::validation::validate_plugin_id;
use crate::Result;
use sha2::{Digest, Sha256};
use std::path::Path;
use wasmnest_base::constants::{
    PLUGIN_DOWNLOAD_TEMP_DIR, PLUGIN_MANIFEST_FILE, PLUGIN_SOURCE_MARKER, SOURCE_FILE_INSTALL,
    WASM_FILE_EXT,
};
use wasmnest_host_api_core::plugin_archive::{PluginArchiveError, PluginArchiveReader};

/// 插件下载安装器
pub struct PluginDownloader;

/// fresh install 替换同 id 残留目录时的数据策略（宿主裁决后传入、默认丢弃）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallDataPolicy {
    /// 丢弃旧数据：残留目录整体清除（含 `plugin.db` 家族）
    Discard,
    /// 恢复旧数据：只保留 `plugin.db` 家族，代码文件全部换新
    Restore,
}

/// 安装模式（内部；决定同 id 目录能否替换、私有库是否保留）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallMode {
    /// 新装：同 id 有效安装目录一律拒绝覆盖
    RejectExisting,
    /// 升级：替换目录内容，恒保留私有库
    Upgrade,
    /// 替换残留：宿主已确认该 id 无运行时安装，按策略替换
    ReplaceResidue(InstallDataPolicy),
}

impl InstallMode {
    /// 同 id 目录存在时是否允许替换
    fn allows_replace(self) -> bool {
        !matches!(self, Self::RejectExisting)
    }

    /// 是否保留同 id 目录里的 `plugin.db` 家族
    fn preserves_private_db(self) -> bool {
        match self {
            // 新装遇到无 plugin.json 的孤儿目录（keep-data 残留）时保留私有库：
            // 与升级同口径，目录本身不构成有效安装，删除前先搬走数据。
            Self::RejectExisting | Self::Upgrade => true,
            Self::ReplaceResidue(policy) => matches!(policy, InstallDataPolicy::Restore),
        }
    }

    /// 日志标签
    fn label(self) -> &'static str {
        match self {
            Self::RejectExisting => "fresh",
            Self::Upgrade => "upgrade",
            Self::ReplaceResidue(InstallDataPolicy::Discard) => "replace-residue-discard",
            Self::ReplaceResidue(InstallDataPolicy::Restore) => "replace-residue-restore",
        }
    }
}

impl PluginDownloader {
    /// 从本地插件包安装（归档读取器显式注入）
    ///
    /// 1. 读取 `plugin.json` 并校验必填字段与 id 格式
    /// 2. 经归档读取端口展开到临时目录（格式安全由适配器裁决）
    /// 3. wasm 文件存在性校验（manifest 声明 rust_library 时）
    /// 4. 写来源标记（file-install）
    /// 5. 移动到 user_plugins_dir/{plugin_id}/
    ///
    /// 拒绝覆盖已存在的同 id 插件（无签名链时无法区分「同作者更新」与
    /// 「冒名顶替替换」，升级走 [`Self::upgrade_from_file_with_archive`]）。
    pub fn install_from_file_with_archive(
        archive: &dyn PluginArchiveReader,
        zip_path: &str,
        user_plugins_dir: &Path,
    ) -> Result<String> {
        let zip_path = Path::new(zip_path);
        Self::ensure_package_exists(zip_path)?;
        Self::install_zip_with(
            archive,
            zip_path,
            user_plugins_dir,
            InstallMode::RejectExisting,
        )
    }

    /// 宿主已裁决「同 id 无运行时安装」后的 fresh install（归档读取器显式注入）
    ///
    /// 磁盘上的同 id 目录不可能是当前生效安装，只可能是：
    /// - `keep_data` 卸载留下的私有库目录（无 plugin.json）；
    /// - 装载期重复裁决被拒的休眠副本 / tombstone 后的内置重装残留（含 plugin.json）。
    ///
    /// 这类目录不能交给 [`Self::install_from_file_with_archive`]（它按「有效安装」
    /// 拒绝覆盖），否则重装被旧目录卡死。是否保留旧数据由 `data_policy` 决定——
    /// **默认丢弃**，只有用户显式选择恢复才保留 `plugin.db` 家族。manifest / 身份 /
    /// 路径 / 摘要 / platform 门禁与普通安装完全一致。
    pub fn install_from_file_replacing_residue_with_archive(
        archive: &dyn PluginArchiveReader,
        zip_path: &str,
        user_plugins_dir: &Path,
        data_policy: InstallDataPolicy,
    ) -> Result<String> {
        let zip_path = Path::new(zip_path);
        Self::ensure_package_exists(zip_path)?;
        Self::install_zip_with(
            archive,
            zip_path,
            user_plugins_dir,
            InstallMode::ReplaceResidue(data_policy),
        )
    }

    /// 升级安装（归档读取器显式注入；同 id 已装时替换目录内容）
    ///
    /// 与 [`Self::install_from_file_with_archive`] 的唯一差异：目标 id 已有有效
    /// 安装时不再拒绝，而是**只保留插件私有库（`plugin.db` 家族）**后整体替换
    /// 目录内容。manifest 校验、身份校验、路径安全、wasm 摘要与 platform 门禁在
    /// 升级路径一字不差——升级放宽的只有「同 id 覆盖」，绝不放宽任何安全裁决。
    /// 目标 id 未安装时退化为普通安装（调用方不为「先查后装」多付一次竞态窗口）。
    pub fn upgrade_from_file_with_archive(
        archive: &dyn PluginArchiveReader,
        zip_path: &str,
        user_plugins_dir: &Path,
    ) -> Result<String> {
        let zip_path = Path::new(zip_path);
        Self::ensure_package_exists(zip_path)?;
        Self::install_zip_with(archive, zip_path, user_plugins_dir, InstallMode::Upgrade)
    }

    /// 读取安装包内 plugin.json 的插件 id（归档读取器显式注入）
    ///
    /// 升级前置：宿主层先于任何落盘动作裁决运行态。校验口径与
    /// `install_zip_with` 一致（manifest 必填 + id 反向域名），保证「预读通过的
    /// id」就是后续安装会落地的 id。
    pub fn peek_plugin_id_with_archive(
        archive: &dyn PluginArchiveReader,
        zip_path: &Path,
    ) -> Result<String> {
        let manifest_str = archive
            .read_manifest(zip_path)
            .map_err(Self::archive_error)?;
        let manifest = crate::manager::validation::parse_manifest_json(&manifest_str)?;
        if !validate_plugin_id(&manifest.id) {
            return Err(crate::AppError::Plugin(format!(
                "plugin.json id {:?} is invalid: must be a reverse-domain name like com.example.plugin",
                manifest.id
            )));
        }
        Ok(manifest.id)
    }

    /// 安装包读取 + 展开后的落盘编排（模式见 [`InstallMode`]）
    ///
    /// 归档读取端口只提供 manifest 文本与展开结果；manifest 解析、身份校验、
    /// wasm 摘要、来源标记与目录替换都留在本函数。
    fn install_zip_with(
        archive: &dyn PluginArchiveReader,
        zip_path: &Path,
        user_plugins_dir: &Path,
        mode: InstallMode,
    ) -> Result<String> {
        // 1. 读取并校验 manifest
        let manifest_str = archive
            .read_manifest(zip_path)
            .map_err(Self::archive_error)?;
        // 解析与必填字段校验走唯一真源
        //
        // 注意：**域侧声明仲裁不在本入口**（起，如 host-pty 的
        // `ptyQuota` 区间）——它挂在装载漏斗的 `DomainHooks::on_manifest_load` 上，
        // 故越界声明在安装期可通过、**装载期被该域拒绝**（fail-visible：插件不装载，
        // 错误日志点名越界值与字段名）。安装期只保证结构性必填字段成立。
        let manifest = crate::manager::validation::parse_manifest_json(&manifest_str)?;
        // 身份校验：id 必须为反向域名格式（防伪造 id 冒名顶替/路径注入）——安装入口独有的一道
        if !validate_plugin_id(&manifest.id) {
            return Err(crate::AppError::Plugin(format!(
                "plugin.json id {:?} is invalid: must be a reverse-domain name like com.example.plugin",
                manifest.id
            )));
        }

        let plugin_id = manifest.id.clone();
        let temp_dir = user_plugins_dir
            .join(PLUGIN_DOWNLOAD_TEMP_DIR)
            .join(&plugin_id);

        // 3. 解压到临时目录
        if temp_dir.exists() {
            std::fs::remove_dir_all(&temp_dir)
                .map_err(|e| crate::AppError::Plugin(format!("Failed to clear temp dir: {}", e)))?;
        }
        std::fs::create_dir_all(&temp_dir)
            .map_err(|e| crate::AppError::Plugin(format!("Failed to create temp dir: {}", e)))?;

        // 3. 解压到临时目录（含体积/条目上限裁决）；失败路径清理临时目录，不留半成品
        if let Err(e) = archive.extract_all(zip_path, &temp_dir) {
            Self::cleanup_temp_dir(&temp_dir);
            return Err(Self::archive_error(e));
        }

        // 4. WASM 文件校验：声明 rust_library 时必须存在；声明 wasm_hash 时必须摘要一致
        if !manifest.rust_library.is_empty() {
            let wasm_path = temp_dir.join(format!("{}{}", manifest.rust_library, WASM_FILE_EXT));
            if !wasm_path.exists() {
                Self::cleanup_temp_dir(&temp_dir);
                return Err(crate::AppError::Plugin(format!(
                    "Plugin package missing WASM file: {}{}",
                    manifest.rust_library, WASM_FILE_EXT
                )));
            }
            if !manifest.wasm_hash.trim().is_empty() {
                let actual = match Self::sha256_file(&wasm_path) {
                    Ok(hash) => hash,
                    Err(e) => {
                        Self::cleanup_temp_dir(&temp_dir);
                        return Err(e);
                    }
                };
                if !actual.eq_ignore_ascii_case(manifest.wasm_hash.trim()) {
                    Self::cleanup_temp_dir(&temp_dir);
                    return Err(crate::AppError::Plugin(format!(
                        "Plugin package WASM content mismatch for {}{}: manifest declares {}, actual {}",
                        manifest.rust_library, WASM_FILE_EXT, manifest.wasm_hash, actual
                    )));
                }
            } else {
                tracing::debug!(
                    plugin_id = %plugin_id,
                    "[PluginDownloader] manifest 未声明 wasm_hash，跳过 WASM 内容摘要校验（内容钉扎由审批门禁承担）"
                );
            }
        }

        // 4b. worker 产物摘要：`workers[].wasmHash` 与主 `wasmHash` **同语义**——
        // 声明即校验、缺省跳过（「wasmHash 语义与主 wasm 一致」）。
        // 只校验声明了摘要的条目：未声明时按「安装期只保结构性必填、文件存在性
        // 交装载入口」的分层**不查**（与 ptyQuota 同款，见 install_zip 头注）；
        // 声明了就无法跳过——读不到文件等于摘要无从比对，直接拒绝并点名。
        //
        // 落在这里而不是装载入口：主 wasm 的摘要校验就在这里，两处同一入口才有
        // 「语义一致」可言；装载入口（`validate_worker_files`）只保文件存在性。
        for worker in &manifest.workers {
            if worker.wasm_hash.trim().is_empty() {
                continue;
            }
            let wasm_path = temp_dir.join("worker").join(&worker.file);
            if !wasm_path.is_file() {
                Self::cleanup_temp_dir(&temp_dir);
                return Err(crate::AppError::Plugin(format!(
                    "Plugin package missing worker WASM: worker/{}\
                     （workers[{}] 声明了 wasmHash，摘要校验需要文件在场）",
                    worker.file, worker.name
                )));
            }
            let actual = match Self::sha256_file(&wasm_path) {
                Ok(hash) => hash,
                Err(e) => {
                    Self::cleanup_temp_dir(&temp_dir);
                    return Err(e);
                }
            };
            if !actual.eq_ignore_ascii_case(worker.wasm_hash.trim()) {
                Self::cleanup_temp_dir(&temp_dir);
                return Err(crate::AppError::Plugin(format!(
                    "Plugin package worker WASM content mismatch for worker/{} (workers[{}]): \
                     manifest declares {}, actual {}",
                    worker.file, worker.name, worker.wasm_hash, actual
                )));
            }
        }

        // 5. 写来源标记（供 dev 副本刷新/未来磁盘审计区分安装来源）
        let marker = temp_dir.join(PLUGIN_SOURCE_MARKER);
        std::fs::write(&marker, SOURCE_FILE_INSTALL).map_err(|e| {
            crate::AppError::Plugin(format!("Failed to write source marker: {}", e))
        })?;

        // 6. 移动到最终目录
        //
        // 默认拒绝覆盖已存在的同 id 有效安装：无签名链时无法区分「同作者更新」与
        // 「冒名顶替替换」，静默替换会让既有权限继续作用于被替换后的新代码，
        // 是权限门禁的旁路。只有两种模式允许替换：
        // - `Upgrade`：宿主已裁决可更新（保数据换代码）；
        // - `ReplaceResidue`：宿主已确认该 id **无运行时安装**，目录只能是残留
        //   （keep-data 卸载 / 被重复裁决拒绝的休眠副本 / tombstone 后重装），
        //   按 `InstallDataPolicy` 决定是否保留旧数据（默认丢弃）。
        //
        // 例外：目录内无 plugin.json 的「孤儿残留」不构成有效安装，默认新装也
        // 先搬走私有库再清目录；Discard 策略则连私有库一起删。
        let final_dir = user_plugins_dir.join(&plugin_id);
        let preserves_db = mode.preserves_private_db();
        if final_dir.exists() && final_dir.join(PLUGIN_MANIFEST_FILE).exists() {
            if !mode.allows_replace() {
                let _ = std::fs::remove_dir_all(&temp_dir);
                return Err(crate::AppError::Plugin(format!(
                    "Plugin '{}' is already installed. Uninstall it first to install a new version.",
                    plugin_id
                )));
            }
            if preserves_db {
                // 私有库（plugin.db 家族）先搬进新包临时目录，再整体换目录——
                // 主库侧的插件存储 / 审批记录按 plugin_id 键存续（宿主层不经卸载路径）
                Self::preserve_private_db(&final_dir, &temp_dir)?;
            } else {
                tracing::info!(
                    plugin_id = %plugin_id,
                    dir = %final_dir.display(),
                    "[PluginDownloader] Discarding retained plugin data before install"
                );
            }
            std::fs::remove_dir_all(&final_dir).map_err(|e| {
                crate::AppError::Plugin(format!(
                    "Failed to remove old plugin dir '{}': {}",
                    final_dir.display(),
                    e
                ))
            })?;
        } else if final_dir.exists() {
            // 无 plugin.json 的孤儿目录（历史安装 / keep-data 卸载留下的插件私有库）：
            // 默认先保留 `plugin.db` 家族再清目录（否则重装会静默丢数据）；
            // Discard 策略按用户选择丢弃旧数据。
            if preserves_db {
                Self::preserve_private_db(&final_dir, &temp_dir)?;
                tracing::warn!(
                    plugin_id = %plugin_id,
                    dir = %final_dir.display(),
                    "[PluginDownloader] Preserving private db from orphan residue dir (no plugin.json) before install"
                );
            } else {
                tracing::info!(
                    plugin_id = %plugin_id,
                    dir = %final_dir.display(),
                    "[PluginDownloader] Discarding orphan residue dir (no plugin.json) before install"
                );
            }
            std::fs::remove_dir_all(&final_dir).map_err(|e| {
                crate::AppError::Plugin(format!(
                    "Failed to remove orphan dir '{}': {}",
                    final_dir.display(),
                    e
                ))
            })?;
        }
        std::fs::rename(&temp_dir, &final_dir).map_err(|e| {
            crate::AppError::Plugin(format!("Failed to move plugin into place: {}", e))
        })?;

        tracing::info!(
            "[PluginDownloader] Plugin '{}' installed to {:?} (source: {}, mode: {})",
            plugin_id,
            final_dir,
            SOURCE_FILE_INSTALL,
            mode.label()
        );
        Ok(plugin_id)
    }

    /// 升级路径的私有库保留：`plugin.db` 及其 sqlite 伴生文件（-wal / -shm）搬进新包目录
    ///
    /// 前置：宿主层已停用插件并丢弃私有库连接（`drop_plugin_db`），文件不再被打开；
    /// 同卷 rename 保证原子性。伴生文件一并保留：连接被正常关闭时它们应已被 sqlite
    /// 收敛，但「升级途中丢数据」的代价远高于多搬两个文件。
    fn preserve_private_db(old_dir: &Path, new_dir: &Path) -> Result<()> {
        let entries = std::fs::read_dir(old_dir).map_err(|e| {
            crate::AppError::Plugin(format!(
                "Failed to read old plugin dir '{}': {}",
                old_dir.display(),
                e
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                crate::AppError::Plugin(format!(
                    "Failed to read old plugin dir entry '{}': {}",
                    old_dir.display(),
                    e
                ))
            })?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name != "plugin.db" && !name.starts_with("plugin.db-") {
                continue;
            }
            let from = entry.path();
            let to = new_dir.join(entry.file_name());
            std::fs::rename(&from, &to).map_err(|e| {
                crate::AppError::Plugin(format!(
                    "Failed to preserve plugin database '{}': {}",
                    from.display(),
                    e
                ))
            })?;
            tracing::info!(
                file = %name,
                "[PluginDownloader] Preserved plugin private database on upgrade"
            );
        }
        Ok(())
    }

    /// 失败路径清理临时目录（残留会在下次安装时被「先清后建」兜底，但白占磁盘）
    fn cleanup_temp_dir(dir: &Path) {
        if dir.exists() {
            if let Err(e) = std::fs::remove_dir_all(dir) {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %e,
                    "[PluginDownloader] 清理插件安装临时目录失败"
                );
            }
        }
    }

    /// 安装包路径存在性检查（安装入口共同的显性前置）
    fn ensure_package_exists(zip_path: &Path) -> Result<()> {
        if zip_path.exists() {
            Ok(())
        } else {
            Err(crate::AppError::Plugin(format!(
                "Plugin package not found: {}",
                zip_path.display()
            )))
        }
    }

    /// 归档读取错误 → 既有插件错误信封（错误文本由适配器保持既有语义）
    fn archive_error(error: PluginArchiveError) -> crate::AppError {
        crate::AppError::Plugin(error.message().to_string())
    }

    /// 计算文件 SHA-256（小写十六进制）
    fn sha256_file(path: &Path) -> Result<String> {
        let content = std::fs::read(path).map_err(|e| {
            crate::AppError::Plugin(format!(
                "Failed to read '{}' for digest: {}",
                path.display(),
                e
            ))
        })?;
        let mut hasher = Sha256::new();
        hasher.update(&content);
        Ok(format!("{:x}", hasher.finalize()))
    }
}

#[cfg(test)]
#[path = "../tests/manager/downloader/tests.rs"]
mod tests;
