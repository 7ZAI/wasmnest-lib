//! fs_auth 单元测试 —— picker 分组（共享夹具与导入见父模块 `tests.rs`）。

use super::*;

/// C-104 契约本体：选中文件**落在已授权目录下** → 静默放行，不弹授权框
///
/// 无头上下文没有弹窗通道：若实现仍去弹窗，这里会因无 AppHandle 被拒——
/// 断言为 true 本身就证明了「没有多问一次」。
#[tokio::test]
async fn picked_file_under_granted_dir_is_silent() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-pick-granted");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"x").expect("write fixture");
    let file = file.to_string_lossy().to_string();

    // 前置：未授权时同一条路径必须被拒（否则本测试恒真）
    assert!(
        !checker
            .authorize_picked("com.wasmnest.test", &[file.clone()])
            .await,
        "未授权的选择结果在无弹窗通道下必须拒绝"
    );

    checker
        .seed_legacy_granted_path("com.wasmnest.test", &dir.to_string_lossy())
        .await
        .unwrap();
    assert!(
        checker.authorize_picked("com.wasmnest.test", &[file]).await,
        "已授权目录下的选择不得再弹框"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "静默放行不得残留 pending"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// C-106 落账粒度：选到**文件** → 目录级授权（父目录），同目录兄弟文件随之免弹
///
/// 这是「一次选 N 个文件不弹 N 次框」的落点：若落账到文件本身，
/// 同目录换文件就会重新弹框。
#[tokio::test]
async fn picker_grant_scope_is_directory_so_siblings_are_covered() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-pick-scope");
    let a = dir.join("a.txt");
    let b = dir.join("b.txt");
    std::fs::write(&a, b"x").expect("write a");
    std::fs::write(&b, b"y").expect("write b");

    assert_eq!(
        directory_scope_target(&a.to_string_lossy()),
        dir.to_string_lossy().to_string(),
        "选到文件 → 落账到所在目录"
    );
    assert_eq!(
        directory_scope_target(&dir.to_string_lossy()),
        dir.to_string_lossy().to_string(),
        "选到目录 → 落账到该目录本身（不得上溯到父目录）"
    );

    // 落账到目录（旧记录口径：目录前缀即覆盖整棵子树）后，兄弟文件必须免弹
    let granted = directory_scope_target(&a.to_string_lossy());
    checker
        .seed_legacy_granted_path("com.wasmnest.test", &granted)
        .await
        .unwrap();
    assert!(
        checker
            .is_granted("com.wasmnest.test", &b.to_string_lossy(), FsOps::READ_WRITE)
            .await
    );
    assert!(
        checker
            .authorize_picked("com.wasmnest.test", &[b.to_string_lossy().to_string()])
            .await,
        "同目录另一个文件应被目录级授权覆盖"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 反例：相邻目录不因「同一个父目录」而放行（组件边界）
#[tokio::test]
async fn picker_grant_does_not_leak_to_adjacent_dir() {
    let checker = headless_checker().await;
    let base = canonical_temp_dir();
    let granted = fixture_dir("fs-auth-pick-adj-granted");
    let sibling = fixture_dir("fs-auth-pick-adj-other");
    let file = sibling.join("secret.txt");
    std::fs::write(&file, b"s").expect("write fixture");

    checker
        .seed_legacy_granted_path(
            "com.wasmnest.test",
            &directory_scope_target(&granted.to_string_lossy()),
        )
        .await
        .unwrap();
    assert!(
        !checker
            .authorize_picked("com.wasmnest.test", &[file.to_string_lossy().to_string()])
            .await,
        "相邻目录（{}）不在授权范围内",
        sibling.display()
    );
    let _ = base;
    std::fs::remove_dir_all(&granted).ok();
    std::fs::remove_dir_all(&sibling).ok();
}

/// C-107 用户取消（空选择）→ 直接放行，且**不产生**授权请求
#[tokio::test]
async fn empty_pick_is_cancelled_not_denied() {
    let checker = headless_checker().await;
    assert!(checker.authorize_picked("com.wasmnest.test", &[]).await);
    assert!(checker.pending_requests.lock().await.is_empty());
}

/// 混合批：已授权目录下的文件静默放行，未授权部分才走弹窗（且无通道 → 整批拒）
#[tokio::test]
async fn mixed_batch_only_ungranted_part_needs_dialog() {
    let checker = headless_checker().await;
    let granted = fixture_dir("fs-auth-pick-mix-granted");
    let other = fixture_dir("fs-auth-pick-mix-other");
    let inside = granted.join("in.txt");
    let outside = other.join("out.txt");
    std::fs::write(&inside, b"1").expect("write in");
    std::fs::write(&outside, b"2").expect("write out");

    checker
        .seed_legacy_granted_path("com.wasmnest.test", &granted.to_string_lossy())
        .await
        .unwrap();
    let batch = vec![
        inside.to_string_lossy().to_string(),
        outside.to_string_lossy().to_string(),
    ];
    assert!(
        !checker.authorize_picked("com.wasmnest.test", &batch).await,
        "含未授权路径的批次不能因为部分已授权而整批放行"
    );

    // 去掉未授权项后，同一批的其余部分静默放行
    assert!(
        checker
            .authorize_picked("com.wasmnest.test", &[inside.to_string_lossy().to_string()])
            .await
    );
    std::fs::remove_dir_all(&granted).ok();
    std::fs::remove_dir_all(&other).ok();
}

/// 落账去重：同一目录重复授权不得堆出重复条目（否则列表无界增长）
#[tokio::test]
async fn saving_same_grant_twice_does_not_duplicate() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-pick-dedupe");
    let path = dir.to_string_lossy().to_string();
    checker
        .seed_legacy_granted_path("com.wasmnest.test", &path)
        .await
        .unwrap();
    checker
        .seed_legacy_granted_path("com.wasmnest.test", &path)
        .await
        .unwrap();
    let stored = checker
        .storage
        .get("com.wasmnest.test", "fs_granted_paths")
        .await
        .expect("storage read");
    let entries = match stored {
        Some(serde_json::Value::Array(arr)) => arr.len(),
        _ => 0,
    };
    assert_eq!(entries, 1, "重复授权不得堆叠条目");
    std::fs::remove_dir_all(&dir).ok();
}

/// C-106 落账链本体（驱动真实 `respond` 路径）：`GrantScope::Directory` 的请求
/// 在「允许 + 记住」后，授权必须落在**目录**上——同目录兄弟文件随之免弹
///
/// 本条是目录粒度的**唯一**行为锁：只断言 `directory_scope_target` 纯函数的话，
/// 把 `respond` 里的 `GrantScope::Directory => path.clone()` 改回「文件本身」
/// 仍会全绿（上一轮变异自检实测如此）——落账发生在 `respond` 内部，必须从这里断言。
#[tokio::test]
async fn respond_with_directory_scope_grants_the_whole_directory() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-pick-respond-dir");
    let a = dir.join("a.txt");
    let b = dir.join("b.txt");
    std::fs::write(&a, b"x").expect("write a");
    std::fs::write(&b, b"y").expect("write b");

    // 手工入队一个待响应请求（无头上下文弹不出也入不了队，故直接构造 pending
    // —— 测的正是 `respond` 里的落账分支）
    let request_id = "req-directory-scope";
    seed_pending(
        &checker,
        request_id,
        "com.wasmnest.test",
        vec![a.to_string_lossy().to_string()],
        FsOps::READ_WRITE,
        GrantScope::Directory,
        AuthOrigin::Picker,
        AuthStrategy::Default,
    )
    .await;

    checker.respond(request_id, FsDecision::AllowRemember).await;

    assert!(
        checker
            .is_granted("com.wasmnest.test", &b.to_string_lossy(), FsOps::READ_WRITE)
            .await,
        "目录粒度授权必须覆盖同目录的其它文件（用户点头的是这个目录）"
    );
    // 选择器落账的操作集是读写：读能力包含在「读写」里（集合覆盖而非相等）
    assert!(
        checker
            .is_granted("com.wasmnest.test", &b.to_string_lossy(), FsOps::READ)
            .await,
        "「读写」授权必须覆盖单独的读请求"
    );
    assert!(checker.pending_requests.lock().await.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

/// 反例（同一条链的另一侧）：`GrantScope::Exact` 的请求只授权**那个文件**，
/// 同目录兄弟文件仍需重新授权——两个粒度必须真的不同
#[tokio::test]
async fn respond_with_exact_scope_grants_only_that_path() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-pick-respond-exact");
    let a = dir.join("a.txt");
    let b = dir.join("b.txt");
    std::fs::write(&a, b"x").expect("write a");
    std::fs::write(&b, b"y").expect("write b");

    let request_id = "req-exact-scope";
    seed_pending(
        &checker,
        request_id,
        "com.wasmnest.test",
        vec![a.to_string_lossy().to_string()],
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
        AuthStrategy::Default,
    )
    .await;

    checker.respond(request_id, FsDecision::AllowRemember).await;

    assert!(
        checker
            .is_granted("com.wasmnest.test", &a.to_string_lossy(), FsOps::READ)
            .await
    );
    assert!(
        !checker
            .is_granted("com.wasmnest.test", &b.to_string_lossy(), FsOps::READ)
            .await,
        "精确粒度不得顺手授权同目录的其它文件"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 反例：拒绝 / 不勾「记住」都不得留下任何授权（否则下次静默放行）
#[tokio::test]
async fn respond_deny_or_no_remember_leaves_no_grant() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-pick-respond-deny");
    let a = dir.join("a.txt");
    std::fs::write(&a, b"x").expect("write a");
    let a = a.to_string_lossy().to_string();

    for (id, decision) in [
        ("req-deny", FsDecision::Deny),
        ("req-no-remember", FsDecision::AllowOnce),
    ] {
        seed_pending(
            &checker,
            id,
            "com.wasmnest.test",
            vec![a.clone()],
            FsOps::READ_WRITE,
            GrantScope::Directory,
            AuthOrigin::Picker,
            AuthStrategy::Default,
        )
        .await;
        checker.respond(id, decision).await;
        assert!(
            !checker
                .is_granted("com.wasmnest.test", &a, FsOps::READ_WRITE)
                .await,
            "{id}（decision={}）不得落授权",
            decision.as_str()
        );
    }
    assert!(checker.pending_requests.lock().await.is_empty());
    // 一次性放行（remember=false）同样**不写旧表**：旧表自迁移起只读
    assert!(
        checker
            .storage
            .get("com.wasmnest.test", "fs_granted_paths")
            .await
            .expect("storage read")
            .is_none(),
        "迁移后 fs_granted_paths 不得再被写入"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ==================== is_granted（WASI 预打开校验，无弹窗） ====================

/// `is_granted` 的免弹窗集合 == `matched_layer` 的集合（不再等于「任意路径」）
///
/// 它是 WASI 预打开与任务单元的唯一判据：这里放开一分，那两条无弹窗通道就放开一分。
#[tokio::test]
async fn is_granted_covers_first_party_dirs_and_persisted_grants_only() {
    let checker = first_party_checker().await;
    // 第三方 + 任意位置的 .claude 段 → 不放开（旧实现在这里返回 true）
    let third_party = std::env::temp_dir()
        .join(".claude")
        .to_string_lossy()
        .to_string();
    assert!(
        !checker
            .is_granted("com.wasmnest.test", &third_party, FsOps::READ)
            .await,
        "第三方插件不得经 is_granted 静默拿到 .claude 目录"
    );
    // 第一方清单内 → 放开（且不经弹窗）
    assert!(
        checker
            .is_granted(
                "test.bedcode",
                &std::env::temp_dir()
                    .join("proj/.claude/settings.json")
                    .to_string_lossy(),
                FsOps::WRITE
            )
            .await
    );
    // 第一方清单外 → 不放开（旧「插件白名单 = 任意路径」已退役）
    assert!(
        !checker
            .is_granted(
                "test.bedcode",
                &std::env::temp_dir().to_string_lossy(),
                FsOps::READ
            )
            .await,
        "白名单插件的全盘特权已退役"
    );
    // 旧记录授权 → 放开（读写都算），且只对获授权的插件放开
    let dir = canonical_temp_dir().join("fs-auth-isgranted");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_string_lossy().to_string();
    assert!(
        !checker
            .is_granted("com.wasmnest.test", &path, FsOps::READ)
            .await
    );
    checker
        .seed_legacy_granted_path("com.wasmnest.test", &path)
        .await
        .unwrap();
    assert!(
        checker
            .is_granted("com.wasmnest.test", &path, FsOps::READ)
            .await
    );
    assert!(
        checker
            .is_granted("com.wasmnest.test", &path, FsOps::READ_WRITE)
            .await,
        "旧记录视作读写都授权（存量用户零感知）"
    );
    assert!(
        !checker
            .is_granted("com.wasmnest.other", &path, FsOps::READ)
            .await
    );
    std::fs::remove_dir_all(&dir).ok();
}
