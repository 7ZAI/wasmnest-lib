//! fs_auth 单元测试 —— path 分组（共享夹具与导入见父模块 `tests.rs`）。

use super::*;

// ==================== 内容 URI（Android SAF） ====================

/// SAF 树 URI 字面量（移动系统目录选择器的真实产物形状）
const SAF_TREE_URI: &str =
    "content://com.android.externalstorage.documents/tree/primary%3A%E8%91%AC%E9%80%81%E7%9A%84%E8%8A%99%E8%8E%89%E8%8E%B2";

#[tokio::test]
async fn check_batch_ungranted_headless_denied_and_pending_cleaned() {
    let checker = headless_checker().await;
    // 未授权路径 + 无头上下文：保守拒绝，且不残留 pending 条目（泄漏回归）
    let path = std::env::temp_dir().to_string_lossy().to_string();
    assert!(
        !checker
            .check_batch("com.wasmnest.test", &[path], FsOps::READ)
            .await
    );
    assert!(checker.pending_requests.lock().await.is_empty());
}

#[tokio::test]
async fn check_batch_empty_paths_returns_true() {
    let checker = headless_checker().await;
    assert!(
        checker
            .check_batch("com.wasmnest.test", &[], FsOps::READ)
            .await
    );
    assert!(checker.pending_requests.lock().await.is_empty());
}

/// canonicalize_path：父目录也不存在（首次写入新子目录文件）时应规范化分隔符
#[test]
fn canonicalize_path_normalizes_separators() {
    let fake = canonical_temp_dir()
        .join("sub-not-exist/deep-not-exist/file.jsonl")
        .to_string_lossy()
        .to_string();
    let canon = FsAuthChecker::canonicalize_path(&fake).expect("nonexistent suffix must resolve");
    // 平台感知断言：Windows 规范化分隔符为 `\`，其余平台保持原样
    // （已存在前缀走真实 canonicalize，不存在的后缀按词法拼接——不再原样返回原文）
    #[cfg(not(windows))]
    assert_eq!(canon.to_string_lossy().as_ref(), fake);
    #[cfg(windows)]
    assert_eq!(
        canon.to_string_lossy().as_ref(),
        fake.replace('/', "\\"),
        "resolved path must use backslash on Windows"
    );
}

/// 形状判定只认 `content://`：其它 scheme 不得借道（它们的授权仍归路径链）
#[test]
fn is_content_uri_only_accepts_content_scheme() {
    assert!(is_content_uri(SAF_TREE_URI));
    assert!(is_content_uri("content://media/external/images/media/42"));
    for other in [
        "file:///sdcard/a",
        "http://example.com/a",
        "data:text/plain,x",
        "/storage/emulated/0/Download",
        "content",
        "",
    ] {
        assert!(!is_content_uri(other), "必须拒绝 {other}");
    }
}

/// 授权键：内容 URI 原样保留（路径链对它会规范化为 None）
#[test]
fn authorization_key_keeps_content_uri_verbatim() {
    let key = authorization_key(SAF_TREE_URI).expect("内容 URI 必须有授权键");
    assert_eq!(key.to_string_lossy(), SAF_TREE_URI);
    assert!(
        FsAuthChecker::canonicalize_path(SAF_TREE_URI).is_none(),
        "前置：路径链确实规范化不了内容 URI（这正是原故障点）"
    );
}

/// 选择器结果门：SAF 树 URI 必须放行（不弹框、不回退成「未授权」）
///
/// 这是 2026-11-06 移动端 file-transfer「添加共享目录必失败」的回归锁：
/// 旧实现把它送进 `canonicalize_path` → 判规范化失败 → 整批拒绝。
#[tokio::test]
async fn picked_saf_tree_uri_is_authorized_without_prompt() {
    let checker = headless_checker().await;
    let picked = vec![SAF_TREE_URI.to_string()];

    assert!(
        checker.authorize_picked("com.wasmnest.test", &picked).await,
        "系统选择器交回的 SAF 树 URI 必须放行（授权由 Android 持久 URI 授权持有）"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "内容 URI 不得弹授权框（无头也没有通道，弹了就是必然失败）"
    );
}

/// 落账：内容 URI 按原样落账，目录粒度不退化成 authority 前缀
#[test]
fn content_uri_grant_target_is_verbatim_for_both_scopes() {
    let exact = FsAuthChecker::grant_target(SAF_TREE_URI, GrantScope::Exact);
    let directory = FsAuthChecker::grant_target(SAF_TREE_URI, GrantScope::Directory);
    assert_eq!(exact.as_deref(), Some(SAF_TREE_URI));
    assert_eq!(
        directory.as_deref(),
        Some(SAF_TREE_URI),
        "内容 URI 没有父目录：目录粒度必须退化为精确，不能产出 authority 前缀"
    );
}

/// 路径 IO 的单路径校验：内容 URI 显性拒绝（`host-fs` 落盘是真实路径 IO）
#[tokio::test]
async fn path_based_check_rejects_content_uri() {
    let checker = headless_checker().await;
    assert!(
        !checker
            .check("com.wasmnest.test", SAF_TREE_URI, FsOp::Read)
            .await,
        "内容 URI 不得经 host-fs 路径校验放行（访问走宿主 SAF 原语）"
    );
    assert!(
        !checker
            .is_granted("com.wasmnest.test", SAF_TREE_URI, FsOps::READ_WRITE)
            .await,
        "无弹窗判据同尺：内容 URI 不在本校验器的授权面内"
    );
}

/// 批量预授权（移动宿主启用期读 `preauth_paths`）：SAF 根不得把启用拦死
///
/// 混合批次（真实路径 + 内容 URI）也必须过：内容 URI 跳过判据，其余仍按
/// 路径正常判——不能因为批里有一条 URI 就整批失败。
#[tokio::test]
async fn batch_preauth_skips_content_uri_but_still_judges_paths() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-content-uri-batch");
    let inside = dir.to_string_lossy().to_string();
    checker
        .seed_legacy_granted_path("com.wasmnest.test", &inside)
        .await
        .expect("seed grant");

    let batch = vec![SAF_TREE_URI.to_string(), inside.clone()];
    assert!(
        checker
            .check_batch("com.wasmnest.test", &batch, FsOps::READ_WRITE)
            .await,
        "内容 URI 应跳过判据，已授权路径应放行"
    );

    // 反向：批里的普通未授权路径仍要被拒（内容 URI 分支不得整批短路）
    let ungranted = canonical_temp_dir()
        .join("fs-auth-content-uri-ungranted")
        .to_string_lossy()
        .to_string();
    let mixed = vec![SAF_TREE_URI.to_string(), ungranted];
    assert!(
        !checker
            .check_batch("com.wasmnest.test", &mixed, FsOps::READ_WRITE)
            .await,
        "内容 URI 的分支不得连坐放行同一批里的未授权普通路径"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 回归锁：`..` 必须被**解析**掉，而不是当作普通组件留在结果里
///
/// 旧实现「目标与父目录都不存在 → 回退为原文」让 `<授权目录>/x/../../outside`
/// 以词法形态通过 `strip_prefix` 前缀匹配，而落盘时 OS 解析 `..` 写到目录外。
#[test]
fn canonicalize_path_resolves_dotdot_through_missing_dirs() {
    let dir = fixture_dir("fs-auth-canon-dotdot");
    let raw = dir.join("missing/deeper/../../outside.txt");
    let canon = FsAuthChecker::canonicalize_path(&raw.to_string_lossy())
        .expect("traversal path must still canonicalize");

    assert!(
        !canon.to_string_lossy().contains(".."),
        "规范化结果不得残留 `..`: {}",
        canon.display()
    );
    assert_eq!(
        canon,
        dir.join("outside.txt"),
        "`missing/deeper/../..` 必须回退到授权目录本身"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 回归锁（符号链接 × `..`）：词法回退把游标带回已存在段后，
/// 后续已存在的组件仍必须 canonicalize（否则 `link` 不会被解析，授权看着在
/// 目录内、落盘却跟着链接走到目录外）
#[cfg(unix)]
#[test]
fn canonicalize_path_resolves_symlink_reentered_after_dotdot() {
    let dir = fixture_dir("fs-auth-canon-symlink");
    // 上次失败可能留下同名夹具（link 已存在会让 symlink 报 EEXIST）
    std::fs::remove_dir_all(&dir).ok();
    let granted = dir.join("granted");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&granted).expect("granted dir");
    std::fs::create_dir_all(&outside).expect("outside dir");
    std::os::unix::fs::symlink(&outside, granted.join("link")).expect("symlink fixture");

    let raw = granted.join("missing/../link/secret.txt");
    let canon =
        FsAuthChecker::canonicalize_path(&raw.to_string_lossy()).expect("path must canonicalize");

    assert_eq!(
        canon,
        outside.join("secret.txt"),
        "`..` 回退后重新进入的已存在段仍要解析符号链接（授权与落盘同一路径口径）"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 回归锁：一个 `fs:write` 目录授权不得写到目录外（读 / 写 / 删三向）
///
/// 攻击形态取自审查报告：`A = 已授权目录`，`A/x/../../outside` 中 `x` 不存在
/// （`exists()` / `parent.exists()` 均为 false，正命中旧实现的回退分支）。
#[tokio::test]
async fn dotdot_traversal_out_of_granted_dir_is_denied() {
    let checker = headless_checker().await;
    let root = fixture_dir("fs-auth-dotdot-escape");
    let granted = root.join("granted");
    std::fs::create_dir_all(&granted).expect("granted dir");
    // 目录外目标：攻击者要覆写的「任意文件」
    let outside = root.join("outside.txt");
    std::fs::write(&outside, b"secret").expect("outside fixture");

    checker
        .seed_legacy_granted_path(
            "com.wasmnest.test",
            &granted.join("seed.jsonl").to_string_lossy(),
        )
        .await
        .expect("seed grant");

    // 前置：授权目录内同形路径必须放行（否则本用例测的不是穿越）
    assert!(
        checker
            .check(
                "com.wasmnest.test",
                &granted.join("new/deep/file.txt").to_string_lossy(),
                FsOp::Write
            )
            .await,
        "授权目录内的新建路径必须放行"
    );

    // 穿越：`granted/x/../../outside.txt` 真实落在 granted 之外
    let escape = format!("{}/x/../../outside.txt", granted.display());
    assert!(
        !checker
            .check("com.wasmnest.test", &escape, FsOp::Read)
            .await,
        "读方向：`..` 穿越必须被拒"
    );
    assert!(
        !checker
            .check("com.wasmnest.test", &escape, FsOp::Write)
            .await,
        "写方向：`..` 穿越必须被拒（删除走同一写授权）"
    );
    assert!(
        !checker
            .is_granted("com.wasmnest.test", &escape, FsOps::READ_WRITE)
            .await,
        "无弹窗面（任务单元 / 预打开）同判据"
    );

    // 落盘口径同源：`host_api::fs` 用 resolve_for_io 的结果做授权与真实 IO，
    // 这里断言它指向的就是目录外那个文件——若解析回落成原文，本断言先红
    let resolved = FsAuthChecker::resolve_for_io(&escape).expect("resolve_for_io must resolve");
    assert_eq!(
        resolved, outside,
        "IO 目标必须是解析后的真实路径（禁止「校验一份、落盘另一份」）"
    );

    std::fs::remove_dir_all(&root).ok();
}

/// 已授权前缀：边界匹配 + 尚不存在的子路径（混合分隔符）也应放行
#[tokio::test]
async fn granted_path_prefix_respects_separator_boundary() {
    let checker = headless_checker().await;
    let base = std::env::temp_dir();
    let granted_dir = base.join("fs-auth-granted");
    std::fs::create_dir_all(&granted_dir).unwrap();
    let granted = granted_dir.to_string_lossy().to_string();

    // 保存授权前缀（父目录形式）
    checker
        .seed_legacy_granted_path("com.wasmnest.test", &format!("{}/data.jsonl", granted))
        .await
        .unwrap();

    // 前缀内、尚不存在的子目录 + 混合分隔符 → 放行（回归首次写新目录场景）
    let inside = format!("{}/conversations/new.jsonl", granted);
    assert!(
        checker
            .check_batch("com.wasmnest.test", &[inside], FsOps::WRITE)
            .await
    );

    // 相邻目录（前缀后紧跟非分隔符）不放行
    let adjacent = format!("{}2/file.jsonl", granted);
    assert!(
        !checker
            .check_batch("com.wasmnest.test", &[adjacent], FsOps::WRITE)
            .await
    );

    std::fs::remove_dir_all(&granted_dir).unwrap();
}
