//! 单元测试面（从 `host_api/platform.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`host_api::platform::tests`），私有项可见性不变。
use super::*;
use crate::host_api::grant_permissions;
use crate::host_api::tests::build_host_ctx;
use crate::permission::PERMISSION_FS_PICK;

const PLUGIN: &str = "com.test.pick";

/// 选择器替身：把「用户在系统选择器里选了什么」变成测试可控输入
///
/// 真选择器（桌面对话框 / 移动 SAF）需要真 AppHandle，单元测试造不出来；
/// 端口把选择器与域机制隔开后，本替身直接驱动「门 → 选择器 → 授权 → JSON」
/// 全链（选择器本体各自的用例住两端宿主）。
struct FakePicker {
    files: Vec<String>,
    folders: Vec<String>,
}

#[async_trait::async_trait]
impl PlatformPickerPort for FakePicker {
    async fn pick_files(&self) -> crate::Result<Vec<String>> {
        Ok(self.files.clone())
    }

    async fn pick_folders(&self) -> crate::Result<Vec<String>> {
        Ok(self.folders.clone())
    }
}

fn fake(files: Vec<String>, folders: Vec<String>) -> Arc<dyn PlatformPickerPort> {
    Arc::new(FakePicker { files, folders })
}

/// 未授权选择器的 fail-visible 错误（[`crate::host_api::ports::PORT_NOT_WIRED`]
/// 的端口名前缀）——无头 / 测试上下文的缺省选择器命中它
fn assert_picker_not_wired(err: &str) {
    assert!(
        err.contains("not wired") && err.contains("platform_picker_"),
        "缺省选择器必须 fail-visible（点名未装配的选择器端口）, got: {err}"
    );
}

// ==================== 权限门（`fs:pick`） ====================

/// C-101 未声明 `fs:pick` → 显性拒绝，且**在弹选择器之前**（若顺序反了错误
/// 会是选择器端口的 fail-visible 那条）
#[test]
fn pick_requires_fs_pick_permission() {
    let ctx = build_host_ctx();
    for perm in ["fs:read", "fs:write", "storage", "peer"] {
        grant_permissions(&ctx, PLUGIN, &[perm]);
        let picker = ctx.platform_picker();
        let err = platform_pick_files(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
            .expect_err("未声明 fs:pick 必须拒绝");
        assert!(
            err.contains(PERMISSION_FS_PICK),
            "错误必须点名缺失的权限位（插件作者据此知道 manifest 补什么），got: {err}"
        );
        assert!(
            !err.contains("not wired"),
            "权限门必须早于选择器：拿到了未装配报错说明顺序反了, got: {err}"
        );
    }
}

/// C-110 分域：`fs:read` / `fs:write` 都不隐含选择器位，反向也不成立
#[test]
fn pick_bit_is_independent_from_read_write() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_PICK]);
    // 声明了 fs:pick → 过得了权限门（下一步才会走到选择器端口；无头上下文
    // 缺省选择器 fail-visible，不是权限错误）
    let picker = ctx.platform_picker();
    let err = platform_pick_files(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
        .expect_err("无头上下文没有装配选择器");
    assert_picker_not_wired(&err);
    assert!(
        !err.contains(PERMISSION_FS_PICK),
        "已声明 fs:pick 不得再报权限缺失, got: {err}"
    );
}

/// `pick-folders`（2026-10-13 统一函数）与 `pick-files` 同门：未声明
/// `fs:pick` 拒绝且早于选择器（防「多选变体绕过准入」的回接形态）
#[test]
fn pick_folders_requires_fs_pick_permission() {
    let ctx = build_host_ctx();
    let picker = ctx.platform_picker();
    let err = platform_pick_folders(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
        .expect_err("未声明 fs:pick 必须拒绝");
    assert!(
        err.contains(PERMISSION_FS_PICK),
        "错误必须点名缺失的权限位（插件作者据此知道 manifest 补什么），got: {err}"
    );
    assert!(
        !err.contains("not wired"),
        "权限门必须早于选择器, got: {err}"
    );
}

// 权限位进 CLI 生成物的断言已随漂移锁迁测试仓：
// `wasmnest-test/cross-end-tests/tests/permission_vocabulary_lock.rs` 的「真源 ↔ 生成物
// 集合相等」整体覆盖；本文件不再读平台 SDK 生成物。

// ==================== 选择器端口到授权链路的全链 ====================
//
// 授权判据本身的用例（已授权目录静默放行 / 未授权保守拒 / 取消不弹框 /
// 落账粒度）在 `security::fs_auth` 的测试模块——那里能读 `pending_requests`
// 私有字段断言「没有多弹一个框」，本文件只锁宿主原语这一层的接线契约。

/// 唯一临时夹具目录（带 pid + 名字后缀，避免并行用例互踩）
fn fixture_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wasmnest-pick-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("fixture dir");
    dir
}

/// 注入选择器的结果**必须过结果门**：未授权 → 拒且不回传；授权后 → 原样交付
///
/// 反向断言（先拒）防「结果门被短路」的回接；正向断言（后放行）防把已授权
/// 选择也一律拒掉的过度收紧。
#[tokio::test]
async fn picker_result_flows_through_authorization_gate() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_PICK]);
    let dir = fixture_dir("files");
    let file = dir.join("picked.txt");
    std::fs::write(&file, b"x").expect("fixture file");
    let file = file.to_string_lossy().to_string();
    let picker = fake(vec![file.clone()], Vec::new());

    let err = platform_pick_files(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
        .expect_err("未授权选择结果在无弹窗通道下必须拒绝，且不得回传路径");
    assert!(err.contains("not authorized"), "got: {err}");
    assert!(
        !err.contains(&file),
        "拒绝时不得把路径回传给插件, got: {err}"
    );

    ctx.fs_auth_checker()
        .seed_legacy_granted_path(PLUGIN, &dir.to_string_lossy())
        .await
        .expect("seed granted dir");
    let json = platform_pick_files(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
        .expect("已授权选择结果必须放行");
    assert_eq!(
        serde_json::from_str::<Vec<String>>(&json).expect("json"),
        vec![file]
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// `pick-folders` 同链：移动 SAF 单选语义的 0/1 项也走同一结果门
#[tokio::test]
async fn folders_picker_result_flows_through_authorization_gate() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_PICK]);
    let dir = fixture_dir("folders");
    let dir_str = dir.to_string_lossy().to_string();
    let picker = fake(Vec::new(), vec![dir_str.clone()]);

    let err = platform_pick_folders(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
        .expect_err("未授权目录在无弹窗通道下必须拒绝");
    assert!(err.contains("not authorized"), "got: {err}");

    ctx.fs_auth_checker()
        .seed_legacy_granted_path(PLUGIN, &dir_str)
        .await
        .expect("seed granted dir");
    let json = platform_pick_folders(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
        .expect("已授权目录必须放行");
    assert_eq!(
        serde_json::from_str::<Vec<String>>(&json).expect("json"),
        vec![dir_str]
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 移动端 SAF 目录树：选择器交回的 `content://` 树 URI 必须原样交付给插件
///
/// 这是「移动端 file-transfer 添加共享目录必失败」的端到端锁：旧链路里
/// 这条 URI 会死在结果门的路径规范化上（`canonicalize_path` 对 URI 返回
/// `None`），用户刚选的目录被报成「未授权」。
#[tokio::test]
async fn saf_tree_uri_from_picker_is_delivered_verbatim() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_PICK]);
    let uri = "content://com.android.externalstorage.documents/tree/primary%3ADownload";
    let picker = fake(Vec::new(), vec![uri.to_string()]);

    let json = platform_pick_folders(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
        .expect("SAF 树 URI 必须交付（授权归 Android 持久 URI 授权）");
    assert_eq!(
        serde_json::from_str::<Vec<String>>(&json).expect("json"),
        vec![uri.to_string()]
    );
}

/// 取消（空选择）不等价于「被拒」：直接回空数组，不需要任何授权弹窗通道
#[tokio::test]
async fn cancelled_pick_returns_empty_without_authorization_prompt() {
    let ctx = build_host_ctx();
    grant_permissions(&ctx, PLUGIN, &[PERMISSION_FS_PICK]);
    let picker = fake(Vec::new(), Vec::new());
    let json = platform_pick_files(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
        .expect("取消必须成功返回");
    assert_eq!(json, "[]");
    let json = platform_pick_folders(ctx.as_ref(), ctx.as_ref(), picker.as_ref(), PLUGIN)
        .expect("取消必须成功返回");
    assert_eq!(json, "[]");
}

// ==================== 既有域（本文件原有用例） ====================
//
// 桌面扩展原有用例（wsl_distro_names / wsl_distros_fail_loudly /
// filter_ipv4 / collect_local_ipv4 一族）已随域函数迁宿主
// `src-tauri/src/plugin/platform.rs`（域函数 + 单测随域走），
// 选择器本体用例同批随宿主实现走。本文件只留交集 pick-* 的机制用例（见上）。
