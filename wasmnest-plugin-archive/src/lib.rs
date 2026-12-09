//! 插件安装包（zip）读取与展开的唯一共享实现
//!
//! 双端宿主共用本 crate：桌面与移动的插件安装入口只经它打开安装包、读取
//! `plugin.json` 原始文本并把整包展开到临时目录。实现只承担**归档格式安全**：
//!
//! - 条目路径拒绝绝对路径、盘符与 `.` / `..` 路径分量（防 zip slip）；
//! - 拒绝符号链接与其他非普通文件条目（不允许安装包在目标目录制造链接）；
//! - 按条目总数、单文件解压字节、总解压字节上限 fail-visible 拒绝（防 zip 炸弹）；
//! - 归档损坏 / 缺少 `plugin.json` / I/O 失败返回带分类的显性错误。
//!
//! 本 crate **不做** manifest 字段校验、插件 id 身份校验、WASM 内容摘要、审批
//! 记录与插件生命周期裁决——那些是核心机制，不能下沉到可替换的归档适配器。

#![deny(missing_docs)]

use std::io::Read;
use std::path::Path;

// 端口词汇随实现一起再导出：宿主侧只需依赖本 crate 即可命名端口与错误分类
// （实现方与消费方共用同一份 trait，不存在第二套端口定义）。
pub use wasmnest_host_api_core::plugin_archive::{
    PluginArchiveError, PluginArchiveErrorKind, PluginArchiveReader,
};

/// zip 解压上限（宿主上下限；越界 fail-visible，绝不静默截断）
///
/// 取值面向「插件包」这一分发形态：产物是一个 index.js + 一个 wasm 模块，正常包
/// 在数 MB 量级。上限既拒绝 zip 炸弹（高压缩比膨胀填满磁盘），也拒绝单文件异常
/// 膨胀。「调用方声明」维度留给后续插件包元数据演进，当前以宿主上下限为准。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// 条目总数上限
    pub max_entries: usize,
    /// 解压后总字节上限
    pub max_total_bytes: u64,
    /// 单文件解压后字节上限
    pub max_single_file_bytes: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 512,
            max_total_bytes: 64 * 1024 * 1024,
            max_single_file_bytes: 32 * 1024 * 1024,
        }
    }
}

/// zip 安装包读取器
///
/// 无状态、可克隆配置：每次调用独立打开包文件，不跨调用持有句柄。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZipPluginArchive {
    limits: ArchiveLimits,
}

impl ZipPluginArchive {
    /// 按默认上限构造
    pub fn new() -> Self {
        Self::default()
    }

    /// 按自定义上限构造（测试与受限宿主使用）
    pub fn with_limits(limits: ArchiveLimits) -> Self {
        Self { limits }
    }

    /// 当前上限
    pub fn limits(&self) -> ArchiveLimits {
        self.limits
    }

    /// 打开包文件；打开与格式校验的错误文本与核心历史入口保持一致
    fn open(&self, package: &Path) -> Result<zip::ZipArchive<std::fs::File>, PluginArchiveError> {
        let file = std::fs::File::open(package).map_err(|e| {
            PluginArchiveError::new(
                PluginArchiveErrorKind::Open,
                format!("Failed to open plugin package: {}", e),
            )
        })?;
        zip::ZipArchive::new(file).map_err(|e| {
            PluginArchiveError::new(
                PluginArchiveErrorKind::InvalidPackage,
                format!("Invalid plugin package: {}", e),
            )
        })
    }

    /// 条目路径安全校验：拒绝绝对路径、盘符、`.` / `..` 路径穿越
    fn is_safe_entry_name(name: &str) -> bool {
        if name.starts_with('/') || name.starts_with('\\') {
            return false;
        }
        if name.contains(':') {
            return false;
        }
        // 规范化后检查是否有 . / .. 段
        let normalized = name.replace('\\', "/");
        if normalized.split('/').any(|seg| seg == ".." || seg == ".") {
            return false;
        }
        true
    }

    /// 条目是否为不允许落盘的非常规文件（符号链接 / FIFO / 设备等）
    fn is_non_regular_entry<R: Read>(entry: &zip::read::ZipFile<'_, R>) -> bool {
        if entry.is_symlink() {
            return true;
        }
        // 未携带 unix mode 的包（Windows 产物）无法判定类型，按普通文件处理；
        // 携带时只允许普通文件与目录。
        entry.unix_mode().is_some_and(|mode| {
            let file_type = mode & 0o170000;
            file_type != 0 && file_type != 0o100000 && file_type != 0o040000
        })
    }
}

impl PluginArchiveReader for ZipPluginArchive {
    fn read_manifest(&self, package: &Path) -> Result<String, PluginArchiveError> {
        let mut archive = self.open(package)?;
        let mut manifest_str = String::new();
        archive
            .by_name("plugin.json")
            .map_err(|e| {
                PluginArchiveError::new(
                    PluginArchiveErrorKind::MissingManifest,
                    format!("Plugin package missing plugin.json: {}", e),
                )
            })?
            .read_to_string(&mut manifest_str)
            .map_err(|e| {
                PluginArchiveError::new(
                    PluginArchiveErrorKind::Io,
                    format!("Failed to read plugin.json: {}", e),
                )
            })?;
        Ok(manifest_str)
    }

    fn extract_all(&self, package: &Path, dest: &Path) -> Result<(), PluginArchiveError> {
        let mut archive = self.open(package)?;
        let limits = self.limits;
        if archive.len() > limits.max_entries {
            return Err(PluginArchiveError::new(
                PluginArchiveErrorKind::TooManyEntries,
                format!(
                    "Plugin package has too many entries: {} (limit {})",
                    archive.len(),
                    limits.max_entries
                ),
            ));
        }

        let mut total_bytes: u64 = 0;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).map_err(|e| {
                PluginArchiveError::new(
                    PluginArchiveErrorKind::Io,
                    format!("Failed to read plugin package entry: {}", e),
                )
            })?;
            let name = entry.name().to_string();
            if entry.is_dir() {
                continue;
            }
            if Self::is_non_regular_entry(&entry) {
                return Err(PluginArchiveError::new(
                    PluginArchiveErrorKind::NonRegularEntry,
                    format!(
                        "Plugin package contains symbolic or non-regular entry: {}",
                        name
                    ),
                ));
            }
            if !Self::is_safe_entry_name(&name) {
                return Err(PluginArchiveError::new(
                    PluginArchiveErrorKind::UnsafePath,
                    format!("Plugin package contains unsafe path: {}", name),
                ));
            }
            let dest_path = dest.join(&name);
            if let Some(parent) = dest_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    PluginArchiveError::new(
                        PluginArchiveErrorKind::Io,
                        format!("Failed to create '{}': {}", name, e),
                    )
                })?;
            }
            let mut out = std::fs::File::create(&dest_path).map_err(|e| {
                PluginArchiveError::new(
                    PluginArchiveErrorKind::Io,
                    format!("Failed to create '{}': {}", name, e),
                )
            })?;
            let written = {
                // 多读 1 字节以识别「刚好越界」；上限取 u64::MAX 时饱和，避免探测值溢出
                let mut limited = (&mut entry).take(limits.max_single_file_bytes.saturating_add(1));
                std::io::copy(&mut limited, &mut out).map_err(|e| {
                    PluginArchiveError::new(
                        PluginArchiveErrorKind::Io,
                        format!("Failed to extract '{}': {}", name, e),
                    )
                })?
            };
            if written > limits.max_single_file_bytes {
                return Err(PluginArchiveError::new(
                    PluginArchiveErrorKind::EntryTooLarge,
                    format!(
                        "Plugin package entry '{}' exceeds size limit ({} bytes)",
                        name, limits.max_single_file_bytes
                    ),
                ));
            }
            total_bytes = total_bytes.saturating_add(written);
            if total_bytes > limits.max_total_bytes {
                return Err(PluginArchiveError::new(
                    PluginArchiveErrorKind::TotalTooLarge,
                    format!(
                        "Plugin package exceeds total size limit ({} bytes)",
                        limits.max_total_bytes
                    ),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    /// 构造 zip：entries 为 (条目名, 内容)
    fn build_zip(dir: &Path, name: &str, entries: &[(&str, &[u8])]) -> PathBuf {
        let path = dir.join(name);
        let file = std::fs::File::create(&path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        for (entry_name, content) in entries {
            writer
                .start_file(*entry_name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(content).unwrap();
        }
        writer.finish().unwrap();
        path
    }

    fn read(_path: &Path) -> ZipPluginArchive {
        ZipPluginArchive::new()
    }

    #[test]
    fn read_manifest_returns_raw_text() {
        let tmp = tempfile::TempDir::new().unwrap();
        let zip = build_zip(
            tmp.path(),
            "ok.zip",
            &[
                ("plugin.json", br#"{"id":"com.test.ok"}"#),
                ("index.js", b"console.log('x')"),
            ],
        );
        let manifest = read(&zip).read_manifest(&zip).unwrap();
        assert_eq!(manifest, r#"{"id":"com.test.ok"}"#);
    }

    #[test]
    fn read_manifest_rejects_missing_manifest() {
        let tmp = tempfile::TempDir::new().unwrap();
        let zip = build_zip(tmp.path(), "missing.zip", &[("index.js", b"x")]);
        let err = read(&zip).read_manifest(&zip).unwrap_err();
        assert_eq!(err.kind(), PluginArchiveErrorKind::MissingManifest);
        assert!(err.to_string().contains("missing plugin.json"), "{err}");
    }

    #[test]
    fn read_manifest_rejects_corrupt_package() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("corrupt.zip");
        std::fs::write(&path, b"not a zip").unwrap();
        let err = read(&path).read_manifest(&path).unwrap_err();
        assert_eq!(err.kind(), PluginArchiveErrorKind::InvalidPackage);
        assert!(err.to_string().contains("Invalid plugin package"), "{err}");
    }

    #[test]
    fn read_manifest_rejects_missing_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("absent.zip");
        let err = read(&path).read_manifest(&path).unwrap_err();
        assert_eq!(err.kind(), PluginArchiveErrorKind::Open);
        assert!(
            err.to_string().contains("Failed to open plugin package"),
            "{err}"
        );
    }

    #[test]
    fn extract_all_writes_regular_entries_and_skips_dirs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let zip = build_zip(
            tmp.path(),
            "ok.zip",
            &[("plugin.json", b"{}"), ("sub/index.js", b"js")],
        );
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        read(&zip).extract_all(&zip, &out).unwrap();
        assert_eq!(std::fs::read(out.join("plugin.json")).unwrap(), b"{}");
        assert_eq!(std::fs::read(out.join("sub/index.js")).unwrap(), b"js");
    }

    #[test]
    fn extract_all_rejects_path_traversal_and_absolute_paths() {
        let tmp = tempfile::TempDir::new().unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();

        for (name, entry) in [
            ("dotdot.zip", "../evil.js"),
            ("absolute.zip", "/abs/evil.js"),
            ("drive.zip", "C:\\windows\\evil.exe"),
            ("dot.zip", "./evil.js"),
        ] {
            let zip = build_zip(tmp.path(), name, &[(entry, b"evil")]);
            let err = read(&zip).extract_all(&zip, &out).unwrap_err();
            assert_eq!(
                err.kind(),
                PluginArchiveErrorKind::UnsafePath,
                "{name}: {err}"
            );
            assert!(err.to_string().contains(entry), "{name}: {err}");
        }
        assert!(!out.join("evil.js").exists());
        assert!(!Path::new("/abs/evil.js").exists());
    }

    #[test]
    fn extract_all_rejects_symlink_entries() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("symlink.zip");
        let file = std::fs::File::create(&path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        writer
            .add_symlink(
                "link",
                "/etc/passwd",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        writer.finish().unwrap();

        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let err = ZipPluginArchive::new()
            .extract_all(&path, &out)
            .unwrap_err();
        assert_eq!(err.kind(), PluginArchiveErrorKind::NonRegularEntry);
        assert!(err.to_string().contains("link"), "{err}");
        assert!(!out.join("link").exists());
    }

    #[test]
    fn extract_all_enforces_entry_count_limit() {
        let tmp = tempfile::TempDir::new().unwrap();
        let zip = build_zip(
            tmp.path(),
            "many.zip",
            &[("a.js", b"a"), ("b.js", b"b"), ("c.js", b"c")],
        );
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let reader = ZipPluginArchive::with_limits(ArchiveLimits {
            max_entries: 2,
            ..ArchiveLimits::default()
        });
        let err = reader.extract_all(&zip, &out).unwrap_err();
        assert_eq!(err.kind(), PluginArchiveErrorKind::TooManyEntries);
        assert!(err.to_string().contains("too many entries"), "{err}");
    }

    #[test]
    fn extract_all_enforces_single_file_limit_on_actual_bytes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let payload = vec![0u8; 32];
        let zip = build_zip(tmp.path(), "big.zip", &[("big.bin", &payload)]);
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let reader = ZipPluginArchive::with_limits(ArchiveLimits {
            max_single_file_bytes: 16,
            ..ArchiveLimits::default()
        });
        let err = reader.extract_all(&zip, &out).unwrap_err();
        assert_eq!(err.kind(), PluginArchiveErrorKind::EntryTooLarge);
        assert!(err.to_string().contains("exceeds size limit"), "{err}");
    }

    #[test]
    fn extract_all_enforces_total_size_limit() {
        let tmp = tempfile::TempDir::new().unwrap();
        let a = vec![0u8; 12];
        let b = vec![0u8; 12];
        let zip = build_zip(tmp.path(), "total.zip", &[("a.bin", &a), ("b.bin", &b)]);
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let reader = ZipPluginArchive::with_limits(ArchiveLimits {
            max_single_file_bytes: 64,
            max_total_bytes: 16,
            ..ArchiveLimits::default()
        });
        let err = reader.extract_all(&zip, &out).unwrap_err();
        assert_eq!(err.kind(), PluginArchiveErrorKind::TotalTooLarge);
        assert!(err.to_string().contains("total size limit"), "{err}");
    }

    #[test]
    fn limits_default_matches_plugin_package_scale() {
        let limits = ArchiveLimits::default();
        assert_eq!(limits.max_entries, 512);
        assert_eq!(limits.max_total_bytes, 64 * 1024 * 1024);
        assert_eq!(limits.max_single_file_bytes, 32 * 1024 * 1024);
        assert_eq!(ZipPluginArchive::default().limits(), limits);
    }

    #[test]
    fn safe_entry_names_reject_traversal_forms() {
        assert!(ZipPluginArchive::is_safe_entry_name("index.js"));
        assert!(ZipPluginArchive::is_safe_entry_name("sub/dir/file.js"));
        assert!(!ZipPluginArchive::is_safe_entry_name("../evil.js"));
        assert!(!ZipPluginArchive::is_safe_entry_name("/abs/path.js"));
        assert!(!ZipPluginArchive::is_safe_entry_name(
            "C:\\windows\\evil.exe"
        ));
        assert!(!ZipPluginArchive::is_safe_entry_name("sub/../evil.js"));
        assert!(!ZipPluginArchive::is_safe_entry_name("./evil.js"));
    }
}
