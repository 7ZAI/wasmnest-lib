//! 单元测试面（从 `manager/types.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`manager::types::tests`），私有项可见性不变。
use super::*;
// 中性词汇：测试段同机制层口径
use crate::manifest::{PluginKind, PluginManifest, PluginState, PluginType};

/// 构造带完整字段的测试 manifest
///
/// 只列本用例真正断言的字段，其余走 `Default`——SDK 追加可选字段时不必回来补格子
/// （会话引擎下沉时 `pty_quota` 追加时六处字面量漏了一处，宿主 `--lib` 红 6 项）。
fn sample_manifest() -> PluginManifest {
    PluginManifest {
        id: "com.wasmnest.test".to_string(),
        name: "Test Plugin".to_string(),
        version: "1.2.3".to_string(),
        description: "descriptive text".to_string(),
        author: "tester".to_string(),
        main: "index.ts".to_string(),
        permissions: vec!["broadcast".to_string(), "storage".to_string()],
        plugin_type: PluginType::Full,
        rust_library: "wasmnest_test.wasm".to_string(),
        ..Default::default()
    }
}

/// 构造测试 LoadedPlugin
fn sample_loaded(source: PluginSource) -> LoadedPlugin {
    LoadedPlugin {
        manifest: sample_manifest(),
        state: PluginState::Activated,
        extension_path: "/nonexistent/plugins/com.wasmnest.test".to_string(),
        activated_at: Some(Utc::now()),
        source,
    }
}

/// PluginSource 序列化为前端友好字符串
#[test]
fn test_plugin_source_as_str() {
    assert_eq!(PluginSource::FileScan.as_str(), "scanned");
    assert_eq!(PluginSource::Wasm.as_str(), "wasm");
}

/// `has_wasm_backend` 真值表：激活 / 停用期 guest 门的「有无 wasm 后端」判据
///
/// 钉住口径：内置 `Wasm` 恒真；`UserInstalled` 随 `rust_library` 而变
/// （非空 = full 形态 zip 安装，必有 wasm 实例）；`FileScan`（纯前端 TS-only）
/// 恒假。缺这张表时 `UserInstalled` 会被误判成「无后端」，装上后不跑
/// `activate()`，命令却照常分发。
#[test]
fn test_has_wasm_backend_truth_table() {
    assert!(PluginSource::Wasm.has_wasm_backend(""));
    assert!(PluginSource::Wasm.has_wasm_backend("wasmnest_test.wasm"));
    assert!(PluginSource::UserInstalled.has_wasm_backend("wasmnest_test.wasm"));
    assert!(!PluginSource::UserInstalled.has_wasm_backend(""));
    assert!(!PluginSource::FileScan.has_wasm_backend("wasmnest_test.wasm"));
}

/// LoadedPlugin → HostPluginInfo 字段一一映射（期望值为手写字面量）
#[test]
fn test_loaded_plugin_to_host_info_mapping() {
    let plugin = sample_loaded(PluginSource::Wasm);
    let info = HostPluginInfo::from(&plugin);

    assert_eq!(info.id, "com.wasmnest.test");
    assert_eq!(info.name, "Test Plugin");
    assert!(info.name_i18n.is_empty(), "缺省清单不得透传本地化名");
    assert_eq!(info.version, "1.2.3");
    assert_eq!(info.description, "descriptive text");
    assert_eq!(info.author, "tester");
    assert_eq!(info.main, "index.ts");
    assert_eq!(info.plugin_type, PluginType::Full);
    assert_eq!(info.kind, PluginKind::BusinessApp);
    assert!(
        !info.background_transport,
        "缺省 manifest（未 opt-in）不得透传出运行期传输租约"
    );
    assert_eq!(info.rust_library, "wasmnest_test.wasm");
    assert_eq!(info.permissions, vec!["broadcast", "storage"]);
    assert_eq!(info.state, PluginState::Activated);
    assert_eq!(info.extension_path, plugin.extension_path);
    assert_eq!(info.source, "wasm");
    // 扩展路径不存在时大小与安装时间均为缺省值
    assert_eq!(info.size_bytes, 0);
    assert!(info.installed_at.is_none());
}

/// 本地化展示名随清单透传：声明即出现（camelCase），缺省不写入投影
#[test]
fn test_host_info_name_i18n_projection() {
    let mut plugin = sample_loaded(PluginSource::Wasm);
    plugin
        .manifest
        .name_i18n
        .insert("zh-CN".to_string(), "示例".to_string());

    let info = HostPluginInfo::from(&plugin);
    assert_eq!(
        info.name_i18n.get("zh-CN").map(String::as_str),
        Some("示例")
    );
    let json = serde_json::to_value(&info).unwrap();
    assert_eq!(json["nameI18n"]["zh-CN"], "示例");

    plugin.manifest.name_i18n.clear();
    let json = serde_json::to_value(&HostPluginInfo::from(&plugin)).unwrap();
    assert!(
        json.get("nameI18n").is_none(),
        "缺省空映射不得出现在前端投影里（旧前端 wire 零变化）"
    );
}

/// icon 与 source 的序列化形态：icon=None 时省略字段，source 原样输出
#[test]
fn test_host_info_serialization_omit_icon() {
    let plugin = sample_loaded(PluginSource::FileScan);
    let info = HostPluginInfo::from(&plugin);
    let json = serde_json::to_value(&info).unwrap();
    assert_eq!(json["source"], "scanned");
    assert_eq!(
        json["pluginType"], "full",
        "PluginType 序列化为 lowercase 形态值"
    );
    assert!(json.get("icon").is_none(), "icon=None 时应省略字段");
    assert!(json.get("installedAt").is_none());
}

/// 装配角色随清单透传，并按 kebab-case 序列化（监控页用它区分服务 / 应用）
#[test]
fn test_host_info_serializes_plugin_kind() {
    let mut plugin = sample_loaded(PluginSource::Wasm);
    plugin.manifest.kind = PluginKind::InternalBusiness;
    let info = HostPluginInfo::from(&plugin);

    assert_eq!(info.kind, PluginKind::InternalBusiness);
    let json = serde_json::to_value(&info).unwrap();
    assert_eq!(json["kind"], "internal-business");

    // 旧载荷缺 kind 时按缺省 L3 反序列化（向后兼容）
    let decoded: HostPluginInfo = serde_json::from_value(json).unwrap();
    let mut legacy = serde_json::to_value(&decoded).unwrap();
    legacy.as_object_mut().unwrap().remove("kind");
    let legacy_info: HostPluginInfo = serde_json::from_value(legacy).unwrap();
    assert_eq!(legacy_info.kind, PluginKind::BusinessApp);
}

/// 运行期传输租约声明随清单透传；缺省 `false` 不写入前端投影（wire 零变化）
#[test]
fn test_host_info_background_transport_projection() {
    let mut plugin = sample_loaded(PluginSource::Wasm);
    plugin.manifest.background_transport = true;
    let info = HostPluginInfo::from(&plugin);
    assert!(info.background_transport);
    let json = serde_json::to_value(&info).unwrap();
    assert_eq!(json["backgroundTransport"], true);

    // 缺省 false：投影里没有该键（旧前端 / 旧载荷按「未声明」解读）
    plugin.manifest.background_transport = false;
    let info = HostPluginInfo::from(&plugin);
    let json = serde_json::to_value(&info).unwrap();
    assert!(json.get("backgroundTransport").is_none());
    let decoded: HostPluginInfo = serde_json::from_value(json).unwrap();
    assert!(!decoded.background_transport);
}

/// icon 有值时透传并在序列化中保留
#[test]
fn test_host_info_serialization_with_icon() {
    let mut plugin = sample_loaded(PluginSource::FileScan);
    plugin.manifest.icon = Some("icon.svg".to_string());
    let info = HostPluginInfo::from(&plugin);
    assert_eq!(info.icon.as_deref(), Some("icon.svg"));
    assert_eq!(info.source, "scanned");
    let json = serde_json::to_value(&info).unwrap();
    assert_eq!(json["icon"], "icon.svg");
}

/// size_bytes 递归统计目录内全部文件字节数（含嵌套目录）
#[test]
fn test_dir_size_counts_nested_files() {
    let dir = tempfile::tempdir().unwrap();
    // 插件根：plugin.json 3 字节；嵌套子目录：a.bin 42 字节
    std::fs::write(dir.path().join("plugin.json"), b"{}").unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("sub").join("a.bin"), vec![0u8; 42]).unwrap();
    assert_eq!(dir_size(dir.path()), 44);
}

/// 不存在的路径统计为 0（不 panic）
#[test]
fn test_dir_size_missing_path_is_zero() {
    let missing = std::path::Path::new("/nonexistent-wasmnest-dir-xyz");
    assert_eq!(dir_size(missing), 0);
}

/// manifest_installed_at：扩展路径含 plugin.json 时返回其 mtime（unix 毫秒）
#[test]
fn test_manifest_installed_at_reads_mtime() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("plugin.json"), b"{}").unwrap();
    let millis = manifest_installed_at(&dir.path().to_string_lossy()).expect("应返回安装时间");
    assert!(millis > 0);
}

/// manifest_installed_at：缺少 plugin.json 时返回 None
#[test]
fn test_manifest_installed_at_missing_returns_none() {
    let dir = tempfile::tempdir().unwrap();
    assert!(manifest_installed_at(&dir.path().to_string_lossy()).is_none());
}

/// From 转换在真实扩展目录上的端到端表现：size_bytes 与 installed_at 来自磁盘
#[test]
fn test_host_info_from_real_extension_dir() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("plugin.json"), b"{}").unwrap();
    std::fs::write(dir.path().join("main.js"), vec![7u8; 100]).unwrap();

    let mut plugin = sample_loaded(PluginSource::Wasm);
    plugin.extension_path = dir.path().to_string_lossy().to_string();
    let info = HostPluginInfo::from(&plugin);

    assert_eq!(info.size_bytes, 102, "plugin.json(2) + main.js(100)");
    assert!(info.installed_at.is_some());
    assert_eq!(info.source, "wasm");
}
