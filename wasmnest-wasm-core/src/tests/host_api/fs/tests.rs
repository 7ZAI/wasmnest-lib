//! 单元测试面（从 `host_api/fs.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`host_api::fs::tests`），私有项可见性不变。
use super::*;
use crate::host_api::grant_permissions;
use crate::host_api::tests::build_host_ctx;
use crate::monitor::MetricsRegistry;
use crate::permission::PERMISSION_FS_WRITE;
use std::sync::Arc;

const PLUGIN: &str = "test-plugin";

/// fs.* 单元的授权预检按管线顺序判两件事，且**不弹窗**（随
/// FsUnitExecutor 自 exec::task 迁入本域；执行器经注册表由 core-task 分发）
#[test]
fn fs_unit_executor_gate_follows_pipeline_order_and_never_prompts() {
    let executor = FsUnitExecutor;
    let ctx = build_host_ctx();
    let dir = bare_temp_root("fs-unit-gate");
    let file = dir.1.join("f.txt");
    std::fs::write(&file, b"x").expect("write fixture");
    let path = file.to_string_lossy().to_string();
    let read_params = serde_json::json!({ "path": path.clone() });

    // ① 未声明 fs:read：文案必须与内层链逐字相同（否则把插件指向无关出路）
    assert_eq!(
        executor
            .execute(&ctx, "test-plugin", "fs.read", &read_params)
            .unwrap_err(),
        "permission denied",
        "缺声明时不得先报目录未授权"
    );

    // ② 声明了但目录未授权：给出可行动出路
    ctx.permission()
        .grant_permissions("test-plugin", &[PERMISSION_FS_READ.to_string()]);
    let err = executor
        .execute(&ctx, "test-plugin", "fs.read", &read_params)
        .expect_err("未授权路径必须被拒");
    assert!(err.contains(&path), "错误文案须点明是哪条路径: {err}");
    assert!(err.contains("request-auth"), "错误文案须给出出路: {err}");

    // ③ 预置持久化授权（= 用户在弹窗里点过「记住」）→ 放行并真实执行成功
    let checker = ctx.fs_auth_checker();
    block_on_async(checker.seed_legacy_granted_path("test-plugin", &path)).expect("seed grant");
    executor
        .execute(&ctx, "test-plugin", "fs.read", &read_params)
        .expect("已授权路径须放行");

    // ④ 授权不跨插件共享；写单元要的是 fs:write（读了授权也不许写）
    executor
        .execute(&ctx, "test-plugin.other", "fs.read", &read_params)
        .expect_err("授权不得跨插件共享");
    let write_params = serde_json::json!({ "path": path.clone(), "data": "x" });
    assert_eq!(
        executor
            .execute(&ctx, "test-plugin", "fs.write", &write_params)
            .unwrap_err(),
        "permission denied",
        "只授 fs:read 不得让写单元过闸"
    );
    ctx.permission().grant_permissions(
        "test-plugin",
        &[
            PERMISSION_FS_READ.to_string(),
            PERMISSION_FS_WRITE.to_string(),
        ],
    );
    executor
        .execute(&ctx, "test-plugin", "fs.write", &write_params)
        .expect("声明 fs:write 后写单元须过预检");

    // ⑤ 非 fs 单元不属于本执行器；缺 path 的 fs 单元由 kind 分支报错，预检不插手
    assert!(
        !executor.matches("process.run-sync"),
        "process 单元不属于 fs 执行器"
    );
    let nopath = serde_json::json!({});
    let err = executor
        .execute(&ctx, "test-plugin", "fs.read", &nopath)
        .unwrap_err();
    assert!(
        err.contains("missing path"),
        "缺 path 由 kind 契约报错: {err}"
    );
}

/// 每个测试独立的临时目录根（纯文件辅助函数用，不经 fs_auth）
fn bare_temp_root(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(name);
    std::fs::create_dir_all(&root).expect("create root");
    (dir, root)
}

/// 临时目录根 + **持久化授权预置**（无弹窗放行的唯一测试入口）
///
/// 旧做法把目录塞进 `.claude` 段借路径白名单免检——那条白名单对**任何**插件都
/// 放行，已退役。这里改走生产同款通道：用户在弹窗里勾选「记住」后落的
/// `fs_granted_paths` 前缀记录，测的仍然是 fs 原语本身而不是授权豁免的后门。
fn granted_temp_root(name: &str, ctx: &WasmHostContext) -> (tempfile::TempDir, std::path::PathBuf) {
    let (dir, root) = bare_temp_root(name);
    let checker = ctx.fs_auth_checker();
    block_on_async(checker.seed_legacy_granted_path(PLUGIN, &root.to_string_lossy()))
        .expect("seed persisted grant");
    (dir, root)
}

// ==================== 私有纯文件操作辅助 ====================

/// write_text_file 自动创建不存在的父目录 + 读写往返
#[test]
fn write_text_file_creates_parent_dirs_roundtrip() {
    let (_dir, root) = bare_temp_root("roundtrip");
    let path = root.join("a/b/c/roundtrip.txt");
    write_text_file(path.to_str().unwrap(), "hello").expect("write ok");
    assert_eq!(
        read_text_file(path.to_str().unwrap()).expect("read ok"),
        "hello"
    );
}

/// read_text_file 不存在的文件返回 NotFound（与 std 语义一致，供上层翻译为 None）
#[test]
fn read_text_file_missing_returns_not_found() {
    let (_dir, root) = bare_temp_root("missing");
    let path = root.join("missing.txt");
    let err = read_text_file(path.to_str().unwrap()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

/// delete_file 幂等：不存在的文件视为成功
#[test]
fn delete_file_missing_idempotent() {
    let (_dir, root) = bare_temp_root("delete");
    let path = root.join("never-exists.txt");
    delete_file(path.to_str().unwrap()).expect("delete missing ok");
    // 写入后删除，再次删除仍 Ok
    write_text_file(path.to_str().unwrap(), "x").unwrap();
    delete_file(path.to_str().unwrap()).expect("delete ok");
    delete_file(path.to_str().unwrap()).expect("delete again ok");
}

/// copy_file 目标父目录不存在时自动创建
#[test]
fn copy_file_creates_parent_dirs() {
    let (_dir, root) = bare_temp_root("copy");
    let src = root.join("src.txt");
    let dst = root.join("deep/nested/dst.txt");
    write_text_file(src.to_str().unwrap(), "payload").unwrap();
    copy_file(src.to_str().unwrap(), dst.to_str().unwrap()).expect("copy ok");
    assert_eq!(read_text_file(dst.to_str().unwrap()).unwrap(), "payload");
}

/// write_file_bytes / read_file_bytes 二进制往返
#[test]
fn write_read_file_bytes_roundtrip() {
    let (_dir, root) = bare_temp_root("bytes");
    let path = root.join("data.bin");
    let bytes: Vec<u8> = (0..=255u8).collect();
    write_file_bytes(path.to_str().unwrap(), &bytes).expect("write ok");
    assert_eq!(read_file_bytes(path.to_str().unwrap()).unwrap(), bytes);
}

// ==================== 权限门禁 ====================

/// 无 fs:read 权限：读被拒绝
#[test]
fn fs_read_permission_denied() {
    let ctx = build_host_ctx();
    let err = fs_read(ctx.as_ref(), PLUGIN, "/tmp/x").unwrap_err();
    assert_eq!(err, "permission denied");
}

/// 无 fs:write 权限：写被拒绝
#[test]
fn fs_write_permission_denied() {
    let ctx = build_host_ctx();
    let err = fs_write(ctx.as_ref(), PLUGIN, "/tmp/x", "data").unwrap_err();
    assert_eq!(err, "permission denied");
}

/// 无 fs:write 权限：删被拒绝
#[test]
fn fs_delete_permission_denied() {
    let ctx = build_host_ctx();
    let err = fs_delete(ctx.as_ref(), PLUGIN, "/tmp/x").unwrap_err();
    assert_eq!(err, "permission denied");
}

/// 无 fs:read 权限：存在性检查被拒绝
#[test]
fn fs_exists_permission_denied() {
    let ctx = build_host_ctx();
    let err = fs_exists(ctx.as_ref(), PLUGIN, "/tmp/x").unwrap_err();
    assert_eq!(err, "permission denied");
}

/// **移动装配面回归锁**：`new_headless`（= 移动 `PluginManager` 用的 `new_with_ports`）
/// 必须和桌面构造器一样注册 fs 仲裁器
///
/// 真机链路（2026-10-15 ai-chatbox SIGILL 崩溃）：移动上下文漏注册 ⇒
/// `authorize_fs` 归到「资源 Fs 未注册仲裁器，默认拒绝」⇒ host-fs 全部原语恒拒
/// ⇒插件 activate 在 `store::init` 失败 ⇒ 插件前端照常加载并调命令 ⇒
/// guest 状态未初始化即 panic ⇒ 真机 trap 未被处理 ⇒ 进程 SIGILL。
/// 授权面已预置（grant + 旧式前缀记录）——本用例只盯「仲裁器在不在」。
#[test]
fn ports_host_ctx_registers_fs_authorizer() {
    let ctx = crate::host_api::tests::build_ports_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ]);
    let (_dir, root) = granted_temp_root("ports-ctx-fs", &ctx);
    let probe = root.join("probe.txt");
    // 未预先创建：存在性检查应得 Ok(false)，而不是「permission denied」
    assert!(
        !fs_exists(ctx.as_ref(), PLUGIN, probe.to_str().unwrap()).unwrap(),
        "移动装配面 fs 原语不得被拒（仲裁器未注册即恒拒）"
    );
}

/// fs_copy 需要读+写双权限：只授 fs:read 时在写校验处被拒绝
#[test]
fn fs_copy_requires_both_permissions() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ]);
    let err = fs_copy(ctx.as_ref(), PLUGIN, "/tmp/a", "/tmp/b").unwrap_err();
    assert_eq!(err, "permission denied");
}

/// fs_request_auth 空路径数组：无需弹窗直接放行（批量请求约定）
#[test]
fn fs_request_auth_empty_paths_ok() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ]);
    assert!(fs_request_auth(ctx.as_ref(), ctx.as_ref(), PLUGIN, "[]").expect("empty paths ok"));
}

/// fs_request_auth 非法 JSON：解析失败
#[test]
fn fs_request_auth_invalid_json_rejected() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ]);
    let err = fs_request_auth(ctx.as_ref(), ctx.as_ref(), PLUGIN, "not-json").unwrap_err();
    assert!(err.contains("invalid paths json"), "got: {}", err);
}

/// 无 fs:read 权限：批量授权请求被拒绝
#[test]
fn fs_request_auth_permission_denied() {
    let ctx = build_host_ctx();
    let err = fs_request_auth(ctx.as_ref(), ctx.as_ref(), PLUGIN, "[]").unwrap_err();
    assert_eq!(err, "permission denied");
}

// ==================== 端到端（已授权临时根 + 内存上下文） ====================

/// 写→读往返（fs_write 自动建父目录；SDK 契约：文件不存在 fs_read 返回 Ok(None)）
#[tokio::test]
async fn fs_write_then_read_roundtrip() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ, PERMISSION_FS_WRITE]);
    let (_dir, root) = granted_temp_root("e2e-roundtrip", &ctx);
    let path = root.join("roundtrip.txt");

    fs_write(ctx.as_ref(), PLUGIN, path.to_str().unwrap(), "hello wasm").expect("write ok");
    let content = fs_read(ctx.as_ref(), PLUGIN, path.to_str().unwrap())
        .expect("read ok")
        .expect("value");
    assert_eq!(content, "hello wasm");
}

/// 不存在的文件：fs_read 返回 Ok(None)（store.rs 等插件依赖此语义处理新建文件）
#[tokio::test]
async fn fs_read_missing_file_returns_none() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ]);
    let (_dir, root) = granted_temp_root("e2e-missing", &ctx);
    let path = root.join("missing.txt");
    assert!(fs_read(ctx.as_ref(), PLUGIN, path.to_str().unwrap())
        .expect("read ok")
        .is_none());
}

/// 存在性检查：写入后 true，删除后 false
#[tokio::test]
async fn fs_exists_tracks_file_lifecycle() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ, PERMISSION_FS_WRITE]);
    let (_dir, root) = granted_temp_root("e2e-exists", &ctx);
    let path = root.join("exists.txt");
    assert!(!fs_exists(ctx.as_ref(), PLUGIN, path.to_str().unwrap()).expect("missing false"));
    fs_write(ctx.as_ref(), PLUGIN, path.to_str().unwrap(), "x").unwrap();
    assert!(fs_exists(ctx.as_ref(), PLUGIN, path.to_str().unwrap()).expect("exists true"));
    fs_delete(ctx.as_ref(), PLUGIN, path.to_str().unwrap()).expect("delete ok");
    assert!(!fs_exists(ctx.as_ref(), PLUGIN, path.to_str().unwrap()).expect("deleted false"));
}

/// fs_delete 幂等：删除不存在的文件同样 Ok
#[tokio::test]
async fn fs_delete_missing_idempotent() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ, PERMISSION_FS_WRITE]);
    let (_dir, root) = granted_temp_root("e2e-delete", &ctx);
    let path = root.join("delete-missing.txt");
    fs_delete(ctx.as_ref(), PLUGIN, path.to_str().unwrap()).expect("delete missing ok");
}

/// fs_copy 端到端：源读授权 + 目标写授权 + 自动创建父目录
#[tokio::test]
async fn fs_copy_end_to_end() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ, PERMISSION_FS_WRITE]);
    let (_dir, root) = granted_temp_root("e2e-copy", &ctx);
    let src = root.join("copy-src.txt");
    let dst = root.join("nested/copy-dst.txt");
    fs_write(ctx.as_ref(), PLUGIN, src.to_str().unwrap(), "payload").unwrap();
    fs_copy(
        ctx.as_ref(),
        PLUGIN,
        src.to_str().unwrap(),
        dst.to_str().unwrap(),
    )
    .expect("copy ok");
    let content = fs_read(ctx.as_ref(), PLUGIN, dst.to_str().unwrap())
        .expect("read ok")
        .expect("value");
    assert_eq!(content, "payload");
}

// ==================== fs 授权经统一框架 + 决策埋点 ====================

/// 埋点：无权限的 fs 访问被框架拒绝 → 决策进 `authz.deny` 计数
/// （改造前 fs 走手工链、不进监控；这是本次的核心可观测性收益）
#[tokio::test]
async fn fs_denied_decision_counted_into_monitor() {
    let ctx = build_host_ctx();
    let monitor = Arc::new(MetricsRegistry::new());
    ctx.security().set_monitor(monitor.clone());

    let err = fs_read(ctx.as_ref(), PLUGIN, "/tmp/denied").unwrap_err();
    assert_eq!(err, "permission denied", "对外错误文案须保持不变");

    let authz = &monitor.snapshot()["plugins"][PLUGIN]["authz"];
    assert_eq!(authz["deny"], 1, "拒绝决策必须进监控埋点");
    assert_eq!(authz["allow"], 0);
}

/// 埋点：已授权路径放行 → 决策进 `authz.allow` 计数
#[tokio::test]
async fn fs_allowed_decision_counted_into_monitor() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ]);
    let monitor = Arc::new(MetricsRegistry::new());
    ctx.security().set_monitor(monitor.clone());

    let (_dir, root) = granted_temp_root("fs-monitor-allow", &ctx);
    let path = root.join("f.txt");
    // 已授权路径放行（文件不存在按 SDK 契约返回 Ok(None)）
    assert!(fs_read(ctx.as_ref(), PLUGIN, path.to_str().unwrap())
        .expect("read ok")
        .is_none());

    let authz = &monitor.snapshot()["plugins"][PLUGIN]["authz"];
    assert_eq!(authz["allow"], 1, "放行决策必须进监控埋点");
    assert_eq!(authz["deny"], 0);
}

/// 等价性：operation 映射 —— 只授 fs:read 时 fs_write 仍被拒绝
/// （框架 FsAuthorizer 的 read/write → 权限映射正确，无越权升格）
#[tokio::test]
async fn fs_write_denied_when_only_read_permission_granted() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ]);
    let (_dir, root) = bare_temp_root("fs-write-gate");
    let path = root.join("f.txt");

    assert_eq!(
        fs_write(ctx.as_ref(), PLUGIN, path.to_str().unwrap(), "x").unwrap_err(),
        "permission denied",
        "read 权限不得用于写操作"
    );
}

/// 等价性：fs_copy 双路径双权限 —— 缺写权限时拒绝（即便源路径可读）
#[tokio::test]
async fn fs_copy_requires_read_and_write_permissions() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ]);
    let (_dir, root) = bare_temp_root("fs-copy-gate");
    let src = root.join("a.txt");
    let dst = root.join("b.txt");

    assert_eq!(
        fs_copy(
            ctx.as_ref(),
            PLUGIN,
            src.to_str().unwrap(),
            dst.to_str().unwrap()
        )
        .unwrap_err(),
        "permission denied",
        "copy 须同时具备源读与目标写授权"
    );
}

/// 等价性：已声明权限但路径未授权（无头无弹窗）→ 强制段拒绝且计数
/// （改造未放宽安全边界：三层校验仍生效）
#[tokio::test]
async fn fs_ungranted_path_denied_by_enforce_stage() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_READ]);
    let monitor = Arc::new(MetricsRegistry::new());
    ctx.security().set_monitor(monitor.clone());

    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("plain").join("f.txt");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "x").unwrap();

    assert_eq!(
        fs_read(ctx.as_ref(), PLUGIN, path.to_str().unwrap()).unwrap_err(),
        "permission denied",
        "非白名单且无授权的路径必须被拒绝"
    );
    assert_eq!(monitor.snapshot()["plugins"][PLUGIN]["authz"]["deny"], 1);
}

/// 非 Windows 目标上 WSL UNC 形态必须显性报错（`Unsupported`）：
/// 不得当成普通本地路径（→ NotFound / PermissionDenied 误导排障），也不得
/// 静默返回 `Ok(false)`（→ 调用方当成「文件不存在 → 跳过 / 重建」）。
#[cfg(not(target_os = "windows"))]
#[test]
fn wsl_unc_path_is_explicitly_unsupported_off_windows() {
    let path = r"\\wsl$\Ubuntu\home\user\file.txt";
    assert!(wsl_path::is_wsl_unc_path(path), "形态判定须全平台可用");

    let cases: Vec<(&str, std::io::Error)> = vec![
        ("read_text_file", read_text_file(path).unwrap_err()),
        ("write_text_file", write_text_file(path, "x").unwrap_err()),
        ("read_file_bytes", read_file_bytes(path).unwrap_err()),
        (
            "write_file_bytes",
            write_file_bytes(path, b"x").unwrap_err(),
        ),
        ("delete_file", delete_file(path).unwrap_err()),
    ];
    for (name, err) in cases {
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::Unsupported,
            "{name} 必须显性不支持，实际：{err}"
        );
        assert!(
            err.to_string().contains("only available on Windows"),
            "{name} 错误文案须点名平台限制：{err}"
        );
    }
}
