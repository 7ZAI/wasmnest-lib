//! 单元测试面（从 `manager/loader.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`manager::loader::tests`），私有项可见性不变。
use super::*;

#[test]
fn test_load_manifest_valid() {
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let plugin_dir = tmp_dir.path().join("com.test.plugin");
    fs::create_dir_all(&plugin_dir).unwrap();

    let manifest_json = serde_json::json!({
        "id": "com.test.plugin",
        "name": "Test Plugin",
        "version": "1.0.0",
        "platform": "both",
        "main": "index.ts",
        "permissions": ["terminal:input", "storage"],
        "contributes": {
            "commands": [{
                "id": "test.hello",
                "title": "Hello"
            }]
        }
    });

    let manifest_path = plugin_dir.join("plugin.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest_json).unwrap(),
    )
    .unwrap();

    let manifest = PluginLoader::load_manifest(&manifest_path).unwrap();
    assert_eq!(manifest.id, "com.test.plugin");
    assert_eq!(manifest.permissions.len(), 2);
    assert_eq!(manifest.contributes.commands.len(), 1);
}

/// worker 声明的 wasm 文件存在性在装载期拒绝（worker 机制）
///
/// 反例先拒（点名 worker 与 worker/ 目录），文件在场后同 manifest 放行——
/// 证明拒绝来自 file 存在性而不是声明本身。结构面（重名 / 路径注入）的用例
/// 在 `validation.rs`（parse 漏斗），本用例钉装载入口的接线。
#[test]
fn test_load_manifest_rejects_missing_worker_file() {
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let plugin_dir = tmp_dir.path().join("com.test.worker");
    fs::create_dir_all(plugin_dir.join("worker")).unwrap();

    let manifest_json = serde_json::json!({
        "id": "com.test.worker",
        "name": "Worker Plugin",
        "version": "1.0.0",
        "platform": "both",
        "pluginType": "backend",
        "workers": [{ "name": "n", "file": "n.wasm" }]
    });
    let manifest_path = plugin_dir.join("plugin.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest_json).unwrap(),
    )
    .unwrap();

    let err = PluginLoader::load_manifest(&manifest_path)
        .err()
        .expect("缺 worker wasm 必须装载期拒绝");
    let text = err.to_string();
    assert!(
        text.contains("workers[n]") && text.contains("n.wasm") && text.contains("worker/"),
        "错误必须点名 worker 名、文件与 worker/ 目录，got: {text}"
    );

    fs::write(plugin_dir.join("worker").join("n.wasm"), b"wasm").unwrap();
    let manifest = PluginLoader::load_manifest(&manifest_path).expect("在场文件放行");
    assert_eq!(manifest.workers.len(), 1);
    assert_eq!(manifest.workers[0].name, "n");
}

#[test]
fn test_load_manifest_missing_id() {
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let plugin_dir = tmp_dir.path().join("bad-plugin");
    fs::create_dir_all(&plugin_dir).unwrap();

    let manifest_json = serde_json::json!({
        "name": "No ID",
        "version": "1.0.0",
        "platform": "both",
        "main": "index.ts"
    });

    let manifest_path = plugin_dir.join("plugin.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest_json).unwrap(),
    )
    .unwrap();

    let result = PluginLoader::load_manifest(&manifest_path);
    assert!(result.is_err());
}

/// 退役字段兼容：`sandbox` 已退役（前端不做隔离，安全边界只在
/// Rust 端与 WASM 端），旧产物带该键时按「老端忽略未知字段」的演进约定照常加载
#[test]
fn test_load_manifest_ignores_retired_sandbox_field() {
    let tmp_dir = tempfile::TempDir::new().unwrap();
    let plugin_dir = tmp_dir.path().join("legacy-sandbox-plugin");
    fs::create_dir_all(&plugin_dir).unwrap();

    let manifest_json = serde_json::json!({
        "id": "com.test.legacy-sandbox",
        "name": "Legacy Sandbox Plugin",
        "version": "1.0.0",
        "platform": "both",
        "main": "index.ts",
        "sandbox": "isolated"
    });

    let manifest_path = plugin_dir.join("plugin.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest_json).unwrap(),
    )
    .unwrap();

    let manifest = PluginLoader::load_manifest(&manifest_path).expect("退役字段不得阻塞加载");
    assert_eq!(manifest.id, "com.test.legacy-sandbox");
}

// ==================== 内置 / 用户目录跨扫描去重（内置先到先得） ====================

/// 在 `dir` 下写一个最小可加载插件目录（目录名 = manifest id，满足身份绑定校验）
fn write_minimal_plugin(dir: &Path, id: &str) {
    write_plugin(dir, id, "1.0.0", None);
}

/// 写一个带可选 `update` 声明的插件（版本 / 更新源可控）
fn write_plugin(dir: &Path, id: &str, version: &str, update: Option<serde_json::Value>) {
    let plugin_dir = dir.join(id);
    fs::create_dir_all(&plugin_dir).unwrap();
    let mut manifest = serde_json::json!({
        "id": id,
        "name": format!("Test {}", id),
        "version": version,
        "platform": "both",
        "main": "index.js",
    });
    if let Some(update) = update {
        manifest["update"] = update;
    }
    fs::write(
        plugin_dir.join("plugin.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(plugin_dir.join("index.js"), "export default {}").unwrap();
}

/// 应用更新覆盖：同更新源且用户副本版本更新 → 用户副本胜出（UserInstalled，
/// 仍需审批）；版本相同 / 更旧 / 更新源不一致 / 用户副本无声明 → 内置胜出。
#[test]
fn test_user_update_shadows_builtin_only_when_newer_same_source() {
    let update = || serde_json::json!({ "provider": "github-release" });
    let cases = [
        // (内置版本, 用户版本, 内置 update, 用户 update, 是否覆盖)
        ("1.0.0", "1.0.1", Some(update()), Some(update()), true),
        ("1.0.0", "1.0.0", Some(update()), Some(update()), false),
        ("1.0.1", "1.0.0", Some(update()), Some(update()), false),
        ("1.0.0", "1.0.1", Some(update()), None, false),
        ("1.0.0", "1.0.1", None, Some(update()), false),
        (
            "1.0.0",
            "1.0.1",
            Some(update()),
            Some(serde_json::json!({ "provider": "github-release", "repo": "other/repo" })),
            false,
        ),
    ];
    for (builtin_version, user_version, builtin_update, user_update, expect_override) in cases {
        let builtin_dir = tempfile::TempDir::new().unwrap();
        let user_dir = tempfile::TempDir::new().unwrap();
        let id = "com.test.updatable";
        write_plugin(builtin_dir.path(), id, builtin_version, builtin_update);
        write_plugin(user_dir.path(), id, user_version, user_update);

        let permission = PermissionManager::new();
        let (builtin, user) =
            PluginLoader::load_builtin_and_user(builtin_dir.path(), user_dir.path(), &permission);
        assert!(builtin.contains_key(id), "内置条目必须始终加载");
        assert_eq!(
            user.contains_key(id),
            expect_override,
            "内置 {builtin_version} / 用户 {user_version} 的覆盖裁决不符"
        );
        if expect_override {
            assert_eq!(
                user.get(id).unwrap().source,
                PluginSource::UserInstalled,
                "更新覆盖必须标 UserInstalled（审批门禁据此分档）"
            );
        }
    }
}

/// 同 id 同时存在于内置与用户目录：内置条目胜出，用户副本必须被拒绝。
///
/// 回归锁：用户副本顶替内置条目 → 信任档从 Wasm/FileScan 降级为 UserInstalled
/// → 随包插件被审批门禁拒绝激活（现象：随包插件报 requires user approval）。
#[test]
fn test_builtin_plugin_wins_over_user_copy_of_same_id() {
    let builtin_dir = tempfile::TempDir::new().unwrap();
    let user_dir = tempfile::TempDir::new().unwrap();
    let shared_id = "com.test.shadowed";
    write_minimal_plugin(builtin_dir.path(), shared_id);
    write_minimal_plugin(user_dir.path(), shared_id);

    let permission = PermissionManager::new();
    let (builtin, user) =
        PluginLoader::load_builtin_and_user(builtin_dir.path(), user_dir.path(), &permission);

    assert!(
        builtin.contains_key(shared_id),
        "内置目录里的插件必须加载，实际: {:?}",
        builtin.keys().collect::<Vec<_>>()
    );
    assert!(
        !user.contains_key(shared_id),
        "同 id 的用户副本必须被拒绝（先到先得），实际: {:?}",
        user.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        builtin
            .get(shared_id)
            .expect("builtin entry")
            .extension_path,
        builtin_dir
            .path()
            .join(shared_id)
            .to_string_lossy()
            .to_string(),
        "胜出条目的扩展路径必须指向内置目录（用户副本不得顶替）"
    );
}

/// 反例（共享去重不得扩大化）：id 不与内置冲突的用户插件照常加载，来源标 UserInstalled
#[test]
fn test_user_plugin_without_id_collision_is_loaded() {
    let builtin_dir = tempfile::TempDir::new().unwrap();
    let user_dir = tempfile::TempDir::new().unwrap();
    write_minimal_plugin(builtin_dir.path(), "com.test.builtin-only");
    write_minimal_plugin(user_dir.path(), "com.test.user-only");

    let permission = PermissionManager::new();
    let (builtin, user) =
        PluginLoader::load_builtin_and_user(builtin_dir.path(), user_dir.path(), &permission);

    assert_eq!(
        builtin.keys().collect::<Vec<_>>(),
        vec!["com.test.builtin-only"],
        "内置目录只含自己的插件"
    );
    assert_eq!(
        user.keys().collect::<Vec<_>>(),
        vec!["com.test.user-only"],
        "无冲突的用户插件必须加载"
    );
    assert_eq!(
        user.get("com.test.user-only").expect("user entry").source,
        PluginSource::UserInstalled,
        "用户目录来源必须显式标 UserInstalled（审批门禁据此分档）"
    );
}

/// 边界：用户目录不存在（尚未安装任何插件）→ 用户侧空结果，内置侧不受影响
#[test]
fn test_missing_user_dir_yields_empty_user_map() {
    let builtin_dir = tempfile::TempDir::new().unwrap();
    write_minimal_plugin(builtin_dir.path(), "com.test.builtin-only");
    let missing_user_dir = tempfile::TempDir::new().unwrap().path().join("not-created");

    let permission = PermissionManager::new();
    let (builtin, user) =
        PluginLoader::load_builtin_and_user(builtin_dir.path(), &missing_user_dir, &permission);

    assert!(user.is_empty(), "缺失目录不得凭空产出插件");
    assert!(
        builtin.contains_key("com.test.builtin-only"),
        "内置目录加载不得因用户目录缺失而中断"
    );
}
