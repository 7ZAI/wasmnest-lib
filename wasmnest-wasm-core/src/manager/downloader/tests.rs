//! 单元测试面（从 `downloader.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`manager::downloader::tests`），私有项可见性不变。
//!
//! 本文件只钉安装编排语义（manifest/身份/摘要/来源标记/数据保留/目录替换），
//! 归档格式安全（路径穿越 / 符号链接 / 条目与体积上限 / 损坏包）由共享适配
//! crate 的单元测试覆盖；这里用内存归档替身驱动同一编排路径。

use super::*;
use std::path::{Path, PathBuf};
use std::result::Result;
use wasmnest_host_api_core::plugin_archive::{
    PluginArchiveError, PluginArchiveErrorKind, PluginArchiveReader,
    UnimplementedPluginArchiveReader,
};

/// 内存安装包替身：只持 manifest 文本与展开后的文件，不涉及压缩格式
struct TestArchive {
    manifest: Option<String>,
    files: Vec<(String, Vec<u8>)>,
}

impl TestArchive {
    fn new(manifest: Option<String>, files: Vec<(String, Vec<u8>)>) -> Self {
        Self { manifest, files }
    }
}

impl PluginArchiveReader for TestArchive {
    fn read_manifest(&self, _package: &Path) -> Result<String, PluginArchiveError> {
        self.manifest.clone().ok_or_else(|| {
            PluginArchiveError::new(
                PluginArchiveErrorKind::MissingManifest,
                "Plugin package missing plugin.json: file not found",
            )
        })
    }

    fn extract_all(&self, _package: &Path, dest: &Path) -> Result<(), PluginArchiveError> {
        for (name, content) in &self.files {
            let path = dest.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    PluginArchiveError::new(
                        PluginArchiveErrorKind::Io,
                        format!("Failed to create '{}': {}", name, e),
                    )
                })?;
            }
            std::fs::write(&path, content).map_err(|e| {
                PluginArchiveError::new(
                    PluginArchiveErrorKind::Io,
                    format!("Failed to create '{}': {}", name, e),
                )
            })?;
        }
        Ok(())
    }
}

/// 安装包路径占位：核心只做存在性检查，内容由替身提供
fn package_path(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(format!("{name}.package"));
    std::fs::write(&path, b"test-package").unwrap();
    path
}

fn install(archive: &TestArchive, path: &Path, plugins_dir: &Path) -> crate::Result<String> {
    PluginDownloader::install_from_file_with_archive(archive, path.to_str().unwrap(), plugins_dir)
}

fn replace_residue(
    archive: &TestArchive,
    path: &Path,
    plugins_dir: &Path,
    policy: InstallDataPolicy,
) -> crate::Result<String> {
    PluginDownloader::install_from_file_replacing_residue_with_archive(
        archive,
        path.to_str().unwrap(),
        plugins_dir,
        policy,
    )
}

fn upgrade(archive: &TestArchive, path: &Path, plugins_dir: &Path) -> crate::Result<String> {
    PluginDownloader::upgrade_from_file_with_archive(archive, path.to_str().unwrap(), plugins_dir)
}

fn peek(archive: &TestArchive, path: &Path) -> crate::Result<String> {
    PluginDownloader::peek_plugin_id_with_archive(archive, path)
}

/// 构造一个合法插件包：plugin.json + index.js + 可选 wasm 文件
///
/// `declares_wasm` 控制 manifest 是否声明 rust_library；`includes_wasm_file`
/// 控制展开结果是否含该文件。
fn build_plugin_package(
    dir: &Path,
    id: &str,
    declares_wasm: bool,
    includes_wasm_file: bool,
) -> (TestArchive, PathBuf) {
    build_plugin_package_with_platform(dir, id, declares_wasm, includes_wasm_file, "both")
}

/// 同上，manifest `platform` 可指定（端门禁用例构造另一端专属声明）
fn build_plugin_package_with_platform(
    dir: &Path,
    id: &str,
    declares_wasm: bool,
    includes_wasm_file: bool,
    platform: &str,
) -> (TestArchive, PathBuf) {
    let wasm_name = format!("lib_{}", id.replace('.', "_"));
    let manifest = serde_json::json!({
        "id": id,
        "name": "Test Plugin",
        "version": "1.0.0",
        "platform": platform,
        "main": "index.js",
        "pluginType": if declares_wasm { "full" } else { "frontend" },
        "rustLibrary": if declares_wasm { wasm_name.clone() } else { String::new() },
        "permissions": [],
        "contributes": {}
    })
    .to_string();
    let mut files = vec![
        ("plugin.json".to_string(), manifest.as_bytes().to_vec()),
        ("index.js".to_string(), b"console.log('test')".to_vec()),
    ];
    if includes_wasm_file {
        files.push((format!("{}.wasm", wasm_name), vec![0u8; 8]));
    }
    (
        TestArchive::new(Some(manifest), files),
        package_path(dir, id),
    )
}

/// 构造带 worker 声明的插件包（`worker/hasher.wasm` + `workers[]`）
///
/// `declared_hash` 直接写进 manifest（`None` = 未声明）。
fn build_worker_package(
    dir: &Path,
    id: &str,
    declared_hash: Option<&str>,
    payload: &[u8],
) -> (TestArchive, PathBuf) {
    let mut worker = serde_json::json!({ "name": "hasher", "file": "hasher.wasm" });
    if let Some(hash) = declared_hash {
        worker["wasmHash"] = serde_json::Value::String(hash.to_string());
    }
    let manifest = serde_json::json!({
        "id": id,
        "name": "Worker Plugin",
        "version": "1.0.0",
        "platform": "both",
        "pluginType": "backend",
        "workers": [worker],
        "permissions": [],
        "contributes": {}
    })
    .to_string();
    let files = vec![
        ("plugin.json".to_string(), manifest.as_bytes().to_vec()),
        ("worker/hasher.wasm".to_string(), payload.to_vec()),
    ];
    (
        TestArchive::new(Some(manifest), files),
        package_path(dir, id),
    )
}

/// worker 产物摘要与主 `wasmHash` 同入口校验（worker 机制）
///
/// 变异判据：摘掉 `install_zip_with` 的 4b 段，摘要不符的包会静默安装成功——声明了
/// 摘要却不校验，等于把完整性声明当装饰。三条覆盖：不符拒绝 / 相符放行 /
/// 未声明跳过（缺省不校验 = 与主 wasm 同语义）。
#[test]
fn install_checks_worker_wasm_hash() {
    let tmp = tempfile::TempDir::new().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let payload = b"worker-wasm-bytes";

    // 反例：摘要不符 → 拒绝，且错误点名 worker 名与文件名
    let id = "com.test.worker-bad";
    let (archive, path) = build_worker_package(tmp.path(), id, Some("deadbeef"), payload);
    let err = install(&archive, &path, &plugins_dir).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("worker WASM content mismatch")
            && text.contains("worker/hasher.wasm")
            && text.contains("hasher"),
        "摘要不符必须点名 worker 与文件，got: {text}"
    );
    assert!(!plugins_dir.join(id).exists(), "拒绝后不得留下半个插件目录");

    // 正例：摘要相符 → 安装成功，worker 产物落在插件包 worker/ 下
    let id = "com.test.worker-ok";
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let real = format!("{:x}", hasher.finalize());
    assert_eq!(real.len(), 64, "sha256 十六进制摘要定长");
    let (archive, path) = build_worker_package(tmp.path(), id, Some(&real), payload);
    install(&archive, &path, &plugins_dir).unwrap();
    assert!(plugins_dir
        .join(id)
        .join("worker")
        .join("hasher.wasm")
        .is_file());

    // 未声明摘要 → 跳过校验（缺省不校验，与主 wasm 同语义）
    let id = "com.test.worker-nohash";
    let (archive, path) = build_worker_package(tmp.path(), id, None, payload);
    install(&archive, &path, &plugins_dir).unwrap();
}

#[test]
fn install_from_file_ok_and_writes_marker() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let (archive, path) = build_plugin_package(tmp.path(), "com.test.install-ok", false, false);

    let id = install(&archive, &path, &plugins_dir).unwrap();
    assert_eq!(id, "com.test.install-ok");

    let final_dir = plugins_dir.join(&id);
    assert!(final_dir.join("plugin.json").exists());
    assert!(final_dir.join("index.js").exists());
    // 来源标记写入（file-install）
    assert_eq!(
        std::fs::read_to_string(final_dir.join(PLUGIN_SOURCE_MARKER)).unwrap(),
        SOURCE_FILE_INSTALL
    );
    // 临时目录已清理（rename 而非残留）
    assert!(!plugins_dir
        .join(PLUGIN_DOWNLOAD_TEMP_DIR)
        .join(&id)
        .exists());
}

#[test]
fn install_requires_wasm_file_when_declared() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    // 声明了 rust_library 但包缺失 wasm 文件 → 拒绝安装
    let (archive, path) = build_plugin_package(tmp.path(), "com.test.missing-wasm", true, false);

    let err = install(&archive, &path, &plugins_dir).unwrap_err();
    assert!(err.to_string().contains("missing WASM"));
    assert!(!plugins_dir.join("com.test.missing-wasm").exists());
}

#[test]
fn install_accepts_wasm_plugin_with_file() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let (archive, path) = build_plugin_package(tmp.path(), "com.test.with-wasm", true, true);

    let id = install(&archive, &path, &plugins_dir).unwrap();
    assert_eq!(id, "com.test.with-wasm");
    let installed = std::fs::read_dir(plugins_dir.join(&id)).unwrap();
    assert!(installed.into_iter().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .ends_with(".wasm")));
}

#[test]
fn install_rejects_duplicate_id() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let (archive, path) = build_plugin_package(tmp.path(), "com.test.dup", false, false);

    install(&archive, &path, &plugins_dir).unwrap();
    let err = install(&archive, &path, &plugins_dir).unwrap_err();
    assert!(err.to_string().contains("already installed"));
}

/// 孤儿残留目录（无 plugin.json，如历史安装遗留的私有数据库 plugin.db）不阻塞
/// 重装：安装前识别为无效安装，清除后继续安装新版本
#[test]
fn install_replaces_orphan_dir_without_plugin_json() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.orphan-replace";

    // 预置孤儿残留：只有私有数据库文件，无 plugin.json（loader 会跳过它）
    let orphan_dir = plugins_dir.join(id);
    std::fs::create_dir_all(&orphan_dir).unwrap();
    std::fs::write(orphan_dir.join("plugin.db"), b"orphan db").unwrap();

    let (archive, path) = build_plugin_package(tmp.path(), id, false, false);
    let installed = install(&archive, &path, &plugins_dir).unwrap();
    assert_eq!(installed, id);

    // 孤儿残留被替换：新插件文件就位；默认入口保留私有库（keep-data 重装语义，
    // 是否丢弃由宿主调用 `install_from_file_replacing_residue(Discard)` 决定）
    assert_eq!(
        std::fs::read(orphan_dir.join("plugin.db")).unwrap(),
        b"orphan db"
    );
    assert!(orphan_dir.join("plugin.json").exists());
    assert!(orphan_dir.join("index.js").exists());
}

/// 有效安装目录（含 plugin.json）仍拒绝覆盖：无签名链时无法区分同作者更新与
/// 冒名顶替，静默替换是权限门禁旁路，升级必须先卸载
#[test]
fn install_still_rejects_valid_existing_install() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.valid-exists";

    // 预置含 plugin.json 的同 id 安装目录（模拟已安装的旧版本）
    let existing = plugins_dir.join(id);
    std::fs::create_dir_all(&existing).unwrap();
    std::fs::write(
        existing.join("plugin.json"),
        "{\"id\":\"com.test.valid-exists\"}",
    )
    .unwrap();
    std::fs::write(existing.join("index.js"), "old").unwrap();

    let (archive, path) = build_plugin_package(tmp.path(), id, false, false);
    let err = install(&archive, &path, &plugins_dir).unwrap_err();
    assert!(err.to_string().contains("already installed"));

    // 原安装目录保持原样，未被替换；临时目录已清理
    assert_eq!(
        std::fs::read_to_string(existing.join("index.js")).unwrap(),
        "old"
    );
    assert!(!plugins_dir.join(PLUGIN_DOWNLOAD_TEMP_DIR).join(id).exists());
}

/// 宿主裁决「无运行时安装」后替换残留（含 plugin.json 的休眠副本）：默认丢弃旧数据
#[test]
fn install_replacing_residue_discards_private_db() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.residue-discard";

    // 预置带 plugin.json 的同 id 残留（装载期重复裁决留下的休眠副本）
    let residue = plugins_dir.join(id);
    std::fs::create_dir_all(&residue).unwrap();
    std::fs::write(
        residue.join("plugin.json"),
        r#"{"id":"com.test.residue-discard"}"#,
    )
    .unwrap();
    std::fs::write(residue.join("index.js"), "old").unwrap();
    std::fs::write(residue.join("plugin.db"), b"old-db").unwrap();
    std::fs::write(residue.join("plugin.db-wal"), b"old-wal").unwrap();

    let (archive, path) = build_plugin_package(tmp.path(), id, false, false);
    let installed =
        replace_residue(&archive, &path, &plugins_dir, InstallDataPolicy::Discard).unwrap();
    assert_eq!(installed, id);

    // 包内容换新；旧数据（私有库 + 伴生文件）全部丢弃
    assert_eq!(
        std::fs::read_to_string(residue.join("index.js")).unwrap(),
        "console.log('test')"
    );
    assert!(
        !residue.join("plugin.db").exists(),
        "Discard 必须删除 plugin.db"
    );
    assert!(
        !residue.join("plugin.db-wal").exists(),
        "Discard 必须删除 plugin.db-wal"
    );
    assert!(!plugins_dir.join(PLUGIN_DOWNLOAD_TEMP_DIR).join(id).exists());
}

/// 恢复旧数据：只保留 plugin.db 家族，代码文件全部换新
#[test]
fn install_replacing_residue_restores_private_db() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.residue-restore";

    let residue = plugins_dir.join(id);
    std::fs::create_dir_all(&residue).unwrap();
    std::fs::write(
        residue.join("plugin.json"),
        r#"{"id":"com.test.residue-restore"}"#,
    )
    .unwrap();
    std::fs::write(residue.join("index.js"), "old").unwrap();
    std::fs::write(residue.join("plugin.db"), b"keep-db").unwrap();
    std::fs::write(residue.join("plugin.db-wal"), b"keep-wal").unwrap();

    let (archive, path) = build_plugin_package(tmp.path(), id, false, false);
    let installed =
        replace_residue(&archive, &path, &plugins_dir, InstallDataPolicy::Restore).unwrap();
    assert_eq!(installed, id);

    // 代码换新，私有库与伴生文件保留
    assert_eq!(
        std::fs::read_to_string(residue.join("index.js")).unwrap(),
        "console.log('test')"
    );
    assert_eq!(
        std::fs::read(residue.join("plugin.db")).unwrap(),
        b"keep-db"
    );
    assert_eq!(
        std::fs::read(residue.join("plugin.db-wal")).unwrap(),
        b"keep-wal"
    );
    assert!(!plugins_dir.join(PLUGIN_DOWNLOAD_TEMP_DIR).join(id).exists());
}

/// 数据-only 孤儿目录 + Discard：旧私有库不得复活到新包
#[test]
fn install_replacing_residue_discards_orphan_private_db() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.orphan-discard";

    let orphan = plugins_dir.join(id);
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("plugin.db"), b"orphan-db").unwrap();

    let (archive, path) = build_plugin_package(tmp.path(), id, false, false);
    replace_residue(&archive, &path, &plugins_dir, InstallDataPolicy::Discard).unwrap();

    assert!(orphan.join("plugin.json").exists(), "新包已落地");
    assert!(
        !orphan.join("plugin.db").exists(),
        "Discard 必须丢弃孤儿私有库"
    );
}

#[test]
fn install_rejects_invalid_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    // 合法包容器但无 plugin.json
    let archive = TestArchive::new(None, vec![("index.js".to_string(), b"x".to_vec())]);
    let path = package_path(tmp.path(), "bad");

    let err = install(&archive, &path, &plugins_dir).unwrap_err();
    assert!(err.to_string().contains("missing plugin.json"));
}

/// 归档读取器缺席（宿主未装配）→ 显性错误且不落盘，绝不静默成功
#[test]
fn install_without_archive_reader_fails_visibly() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let path = package_path(tmp.path(), "unwired");
    let reader = UnimplementedPluginArchiveReader;

    let err = PluginDownloader::install_from_file_with_archive(
        &reader,
        path.to_str().unwrap(),
        &plugins_dir,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("plugin archive reader not wired"),
        "缺适配器必须显性报错，got: {err}"
    );
    assert!(!plugins_dir.exists(), "缺适配器不得创建安装目录");

    let err = PluginDownloader::peek_plugin_id_with_archive(&reader, &path).unwrap_err();
    assert!(
        err.to_string().contains("plugin archive reader not wired"),
        "缺适配器必须显性报错，got: {err}"
    );
}

/// `platform` 门禁（桌面端）：仅移动端声明的包在安装期显性拒绝
///
/// 与目录扫描侧 `validate_platform` 同判据：两条安装入口都经
/// `parse_manifest_json` 漏斗，任一侧摘掉门禁即转红。拒绝必须发生在
/// 任何落盘之前（目标目录与临时目录都不该出现）。
#[cfg(feature = "desktop-assembly")]
#[test]
fn install_rejects_platform_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let (archive, path) = build_plugin_package_with_platform(
        tmp.path(),
        "com.test.mobile-only",
        false,
        false,
        "mobile",
    );

    let err = install(&archive, &path, &plugins_dir).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("platform") && text.contains("mobile") && text.contains("both"),
        "拒绝必须点名字段、声明值与可用取值，got: {text}"
    );
    assert!(!plugins_dir.join("com.test.mobile-only").exists());
    assert!(!plugins_dir
        .join(PLUGIN_DOWNLOAD_TEMP_DIR)
        .join("com.test.mobile-only")
        .exists());
}

/// 构造声明 rust_library + wasmHash 的 full 形态插件包
fn build_wasm_package(
    dir: &Path,
    id: &str,
    wasm_bytes: &[u8],
    declared_hash: &str,
) -> (TestArchive, PathBuf) {
    let wasm_name = format!("lib_{}", id.replace('.', "_"));
    let manifest = serde_json::json!({
        "id": id,
        "name": "Test Plugin",
        "version": "1.0.0",
        "platform": "both",
        "main": "index.js",
        "pluginType": "full",
        "rustLibrary": wasm_name,
        "wasmHash": declared_hash,
        "permissions": [],
        "contributes": {}
    })
    .to_string();
    let files = vec![
        ("plugin.json".to_string(), manifest.as_bytes().to_vec()),
        ("index.js".to_string(), b"console.log('test')".to_vec()),
        (format!("{}.wasm", wasm_name), wasm_bytes.to_vec()),
    ];
    (
        TestArchive::new(Some(manifest), files),
        package_path(dir, id),
    )
}

/// 测试侧独立计算摘要（不复用被测实现，避免自证）
fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// 声明的 wasmHash 与实际文件不符 → 拒绝安装（内容被替换的包不得落地）
#[test]
fn install_rejects_wasm_digest_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.hash-mismatch";
    let wasm_bytes = b"REAL-WASM-BYTES";

    let (archive, path) =
        build_wasm_package(tmp.path(), id, wasm_bytes, &sha256_hex(b"TAMPERED-BYTES"));
    let err = install(&archive, &path, &plugins_dir).unwrap_err();
    assert!(
        err.to_string().contains("WASM content mismatch"),
        "错误必须点明是内容摘要不符，实际: {err}"
    );
    assert!(!plugins_dir.join(id).exists(), "校验失败不得留下安装目录");
    assert!(
        !plugins_dir.join(PLUGIN_DOWNLOAD_TEMP_DIR).join(id).exists(),
        "校验失败必须清理临时目录"
    );
}

/// 声明的 wasmHash 与实际文件一致 → 安装成功（正例，含大小写不敏感）
#[test]
fn install_accepts_matching_wasm_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.hash-match";
    let wasm_bytes = b"REAL-WASM-BYTES";

    let declared = sha256_hex(wasm_bytes).to_uppercase();
    let (archive, path) = build_wasm_package(tmp.path(), id, wasm_bytes, &declared);
    let installed = install(&archive, &path, &plugins_dir).unwrap();
    assert_eq!(installed, id);
    assert!(plugins_dir.join(id).join("plugin.json").exists());
}

/// 未声明 wasmHash（空串）→ 跳过摘要校验（既有包零迁移）
#[test]
fn install_skips_digest_when_hash_absent() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.hash-absent";

    let (archive, path) = build_wasm_package(tmp.path(), id, b"ANY-WASM", "");
    let installed = install(&archive, &path, &plugins_dir).unwrap();
    assert_eq!(installed, id);
}

/// 跨语言真源锁：生产者 `packages/plugin-sdk-desktop/bin/wasm-hash.js` 与宿主
/// 必须算出同一个串。这里的向量与 SDK 用例 `__tests__/wasm-hash.test.ts` 的
/// `WASM_BYTES_SHA256` 是同一条（外部独立实现算出后双向钉死）——换算法、换大小写、
/// 换取文件规则，两侧任一偏离都在此转红。
#[test]
fn producer_and_host_share_the_same_digest_vector() {
    const VECTOR_BYTES: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    const VECTOR_SHA256: &str = "93a44bbb96c751218e4c00d479e4c14358122a389acca16205b1e4d0dc5f9476";

    // 取文件规则同源：JS 侧 `${rustLibrary}.wasm` 用的字面量必须等于本常量
    assert_eq!(
        WASM_FILE_EXT, ".wasm",
        "生产者按 `.wasm` 后缀取文件，改这里要同步改 wasm-hash.js"
    );

    let tmp = tempfile::tempdir().unwrap();
    let wasm = tmp.path().join("wasmnest_plugin_vector.wasm");
    std::fs::write(&wasm, VECTOR_BYTES).unwrap();
    assert_eq!(
        PluginDownloader::sha256_file(&wasm).unwrap(),
        VECTOR_SHA256,
        "宿主摘要与生产者钉死的向量不符（算法/输出形态漂移）"
    );

    // 生产者产出的清单值确实被宿主接受（小写 64 位十六进制、trim 后比对）
    let plugins_dir = tmp.path().join("plugins");
    let (archive, path) = build_wasm_package(
        tmp.path(),
        "com.test.vector-pin",
        VECTOR_BYTES,
        VECTOR_SHA256,
    );
    let installed = install(&archive, &path, &plugins_dir).unwrap();
    assert_eq!(installed, "com.test.vector-pin");

    // 反例：同一批字节但摘要被换成另一条合法形态的向量 → 拒装
    let (bad_archive, bad_path) = build_wasm_package(
        tmp.path(),
        "com.test.vector-drift",
        VECTOR_BYTES,
        "3f499bf4c9e7483e804244d5e485b3537b2135690a7ce7b3fd7cb2544217d729",
    );
    let err = install(&bad_archive, &bad_path, &plugins_dir).unwrap_err();
    assert!(
        err.to_string().contains("WASM content mismatch"),
        "摘要漂移必须被拒装，实际: {err}"
    );
}

// ==================== 升级安装（应用版本更新链路） ====================

/// 构造自定义 index.js 内容的合法插件包（升级用例区分新旧版本内容）
fn build_plugin_package_body(dir: &Path, id: &str, index_body: &str) -> (TestArchive, PathBuf) {
    let manifest = serde_json::json!({
        "id": id,
        "name": "Test Plugin",
        "version": "2.0.0",
        "platform": "both",
        "main": "index.js",
        "pluginType": "frontend",
        "rustLibrary": "",
        "permissions": [],
        "contributes": {}
    })
    .to_string();
    let files = vec![
        ("plugin.json".to_string(), manifest.as_bytes().to_vec()),
        ("index.js".to_string(), index_body.as_bytes().to_vec()),
    ];
    (
        TestArchive::new(Some(manifest), files),
        package_path(dir, &format!("{id}-v2")),
    )
}

/// 升级：目录内容被替换，私有库 plugin.db 原样保留
#[test]
fn upgrade_replaces_content_and_preserves_private_db() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.upgrade-ok";

    let (v1_archive, v1_path) = build_plugin_package(tmp.path(), id, false, false);
    install(&v1_archive, &v1_path, &plugins_dir).unwrap();
    std::fs::write(plugins_dir.join(id).join("plugin.db"), b"old-data").unwrap();

    let (v2_archive, v2_path) = build_plugin_package_body(tmp.path(), id, "new-version-marker");
    upgrade(&v2_archive, &v2_path, &plugins_dir).unwrap();

    let final_dir = plugins_dir.join(id);
    assert_eq!(
        std::fs::read_to_string(final_dir.join("plugin.db")).unwrap(),
        "old-data",
        "私有库必须在升级后保留"
    );
    assert_eq!(
        std::fs::read_to_string(final_dir.join("index.js")).unwrap(),
        "new-version-marker",
        "包内容必须被替换为新版本"
    );
    assert!(final_dir.join(PLUGIN_SOURCE_MARKER).exists());
    assert!(!plugins_dir.join(PLUGIN_DOWNLOAD_TEMP_DIR).join(id).exists());
}

/// 升级目标未安装 → 退化为普通安装（不为「先查后装」留竞态窗口）
#[test]
fn upgrade_on_missing_install_behaves_as_install() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.upgrade-fresh";

    let (archive, path) = build_plugin_package_body(tmp.path(), id, "fresh");
    let installed = upgrade(&archive, &path, &plugins_dir).unwrap();
    assert_eq!(installed, id);
    assert!(plugins_dir.join(id).join("index.js").exists());
}

/// peek_plugin_id：合法包返回 id；包内无 plugin.json / id 非法 → 显性拒绝
#[test]
fn peek_plugin_id_validates_like_install() {
    let tmp = tempfile::tempdir().unwrap();
    let (archive, path) = build_plugin_package(tmp.path(), "com.test.peek-ok", false, false);
    assert_eq!(peek(&archive, &path).unwrap(), "com.test.peek-ok");

    // 与 install_rejects_invalid_manifest 同构造：合法容器但无 plugin.json
    let bad = TestArchive::new(None, vec![("index.js".to_string(), b"x".to_vec())]);
    let bad_path = package_path(tmp.path(), "no-manifest");
    let err = peek(&bad, &bad_path).unwrap_err();
    assert!(err.to_string().contains("plugin.json"), "实际: {err}");
}

/// 升级路径 platform 门禁照走：mobile-only 包拒升级，旧安装原样保留
#[cfg(feature = "desktop-assembly")]
#[test]
fn upgrade_still_enforces_platform_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.upgrade-platform";

    let (v1_archive, v1_path) = build_plugin_package(tmp.path(), id, false, false);
    install(&v1_archive, &v1_path, &plugins_dir).unwrap();
    std::fs::write(plugins_dir.join(id).join("plugin.db"), b"keep").unwrap();

    let (mobile_archive, mobile_path) =
        build_plugin_package_with_platform(tmp.path(), id, false, false, "mobile");
    let err = upgrade(&mobile_archive, &mobile_path, &plugins_dir).unwrap_err();
    assert!(err.to_string().contains("platform"), "实际: {err}");
    assert_eq!(
        std::fs::read_to_string(plugins_dir.join(id).join("plugin.db")).unwrap(),
        "keep",
        "被拒升级不得破坏旧安装"
    );
    assert_eq!(
        std::fs::read_to_string(plugins_dir.join(id).join("index.js")).unwrap(),
        "console.log('test')",
        "被拒升级不得替换包内容"
    );
}

/// 升级路径 wasm 摘要门禁照走：摘要不符拒升级，旧安装原样保留
#[test]
fn upgrade_still_enforces_wasm_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins_dir = tmp.path().join("plugins");
    let id = "com.test.upgrade-digest";

    let (v1_archive, v1_path) = build_wasm_package(
        tmp.path(),
        id,
        b"REAL-WASM-V1",
        &sha256_hex(b"REAL-WASM-V1"),
    );
    install(&v1_archive, &v1_path, &plugins_dir).unwrap();

    let (v2_archive, v2_path) =
        build_wasm_package(tmp.path(), id, b"REAL-WASM-V2", &sha256_hex(b"TAMPERED"));
    let err = upgrade(&v2_archive, &v2_path, &plugins_dir).unwrap_err();
    assert!(
        err.to_string().contains("WASM content mismatch"),
        "实际: {err}"
    );
    let wasm_name = format!("lib_{}", id.replace('.', "_"));
    assert_eq!(
        std::fs::read(plugins_dir.join(id).join(format!("{wasm_name}.wasm"))).unwrap(),
        b"REAL-WASM-V1",
        "被拒升级不得替换 wasm"
    );
}
