//! fs_auth 单元测试 —— prompt 分组（共享夹具与导入见父模块 `tests.rs`）。

use super::*;

/// 命中层的归属必须说得出来（日志「为什么这次没弹框」全靠它）
///
/// 迁移起旧记录与新记录分成两层：`legacy-grant` 与 `record-grant` 必须报得开，
/// 否则「为什么这次没弹框」在迁移期无法回答（是旧记录在兜底还是新记录命中）。
#[tokio::test]
async fn matched_layer_names_the_reason_for_no_dialog() {
    let checker = first_party_checker().await;
    let base = canonical_temp_dir();
    let dir = base.join("fs-auth-layer");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("f.txt");

    // 未授权：无层可报（结论 = 进询问，且带上弹出时档位 = 默认档）
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ)
            .await,
        NoDialogDecision::Ask(AuthStrategy::Default),
        "未授权路径不得凭空报出一层"
    );

    // 旧版扁平前缀（只读回退）→ legacy-grant
    checker
        .seed_legacy_granted_path("com.wasmnest.test", &file.to_string_lossy())
        .await
        .unwrap();
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ)
            .await,
        NoDialogDecision::Allowed(FsGrantLayer::LegacyGrant)
    );

    // 授权记录（走真实 respond 落账）→ record-grant
    let second = dir.join("g.txt");
    let request_id = "req-layer-record";
    seed_pending(
        &checker,
        request_id,
        "com.wasmnest.test",
        vec![second.to_string_lossy().to_string()],
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
        AuthStrategy::Default,
    )
    .await;
    checker.respond(request_id, FsDecision::AllowRemember).await;
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &second, FsOps::READ)
            .await,
        NoDialogDecision::Allowed(FsGrantLayer::RecordGrant)
    );

    // 第一方目录 → first-party-dir（与上面两层分得开）
    let claude = base.join("proj").join(".claude").join("settings.json");
    assert_eq!(
        checker
            .decide_without_dialog("test.bedcode", &claude, FsOps::WRITE)
            .await,
        NoDialogDecision::Allowed(FsGrantLayer::FirstPartyDir)
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 正例：「总是询问」下已授权目录**仍询问**（跳过 allow 记录），改回默认档即时恢复
///
/// 变异判据（指定的变异自检）：把 `StrategyStep::Ask` 分支改回继续读记录 ——
/// 本条的「仍要问」两处断言（`decide_without_dialog` / `check`）转红。
#[tokio::test]
async fn always_ask_skips_new_table_records_and_asks_again() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ask-records");
    let file = dir.join("data.jsonl");
    std::fs::write(&file, b"x").expect("write fixture");
    let file_s = file.to_string_lossy().to_string();

    grant_via_respond(
        &checker,
        "req-ask-read",
        "com.wasmnest.test",
        &file_s,
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
    )
    .await;
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await,
        "前置：默认档下记录命中即静默放行（否则本用例恒真）"
    );

    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::AlwaysAsk).await;
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ)
            .await,
        NoDialogDecision::Ask(AuthStrategy::AlwaysAsk),
        "总是询问档必须跳过 allow 记录（记录命中也不再免弹窗）"
    );
    assert!(
        !checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await,
        "已授权目录在总是询问档下仍要问（无头上下文 → 拒）"
    );
    assert!(
        !checker
            .is_granted("com.wasmnest.test", &file_s, FsOps::READ)
            .await,
        "无弹窗面（WASI 预打开 / 任务单元）同判据：跳过记录 = 不再是 granted"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "无弹窗通道的拒绝不得残留 pending"
    );

    // 实时读取：改回默认档，同一个目录立刻恢复「记录命中即静默」
    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::Default).await;
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await,
        "改回默认档后记录重新生效——档位判定时实时读取，不做激活期快照"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 「总是询问」跳过的是**全部** allow 记录：旧版扁平前缀回退同样不例外
#[tokio::test]
async fn always_ask_skips_legacy_fallback_too() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ask-legacy");
    let file = dir.join("legacy.jsonl");
    std::fs::write(&file, b"x").expect("write fixture");
    let file_s = file.to_string_lossy().to_string();

    checker
        .seed_legacy_granted_path("com.wasmnest.test", &dir.to_string_lossy())
        .await
        .unwrap();
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Write)
            .await,
        "前置：只有旧记录时写可放行"
    );

    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::AlwaysAsk).await;
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ_WRITE)
            .await,
        NoDialogDecision::Ask(AuthStrategy::AlwaysAsk),
        "旧记录也是 allow 记录的一种形态，总是询问档不得读它"
    );
    assert!(
        !checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 反例（第 0 层判据）：「总是询问」下已有 deny 记录**不再询问**
///
/// 跳过的只是 allow 记录——用户明确说过的「以后都拒绝」在更靠前的第 0 层就拦下，
/// 否则同一条硬拒绝会每次访问重新弹窗，等于把 deny 记录作废。
/// 变异判据（指定的变异自检）：把 deny 判定移到策略层之后（或让 `Ask` 直通询问），
/// 本条「不弹窗」的断言转红。
#[tokio::test]
async fn always_ask_still_honours_deny_records_without_dialog() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ask-deny");
    let file = dir.join("secret.jsonl");
    std::fs::write(&file, b"x").expect("write fixture");
    let file_s = file.to_string_lossy().to_string();

    checker
        .auth_records()
        .deny(
            "com.wasmnest.test",
            AuthResource::Fs,
            &dir.to_string_lossy(),
            AuthRecordSource::UserDeny,
        )
        .await
        .expect("seed deny");
    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::AlwaysAsk).await;

    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ)
            .await,
        NoDialogDecision::Denied,
        "deny 记录优先于策略档位：总是询问档下仍是硬拒绝"
    );
    assert!(
        !checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await
    );
    assert!(
        !checker
            .check_batch(
                "com.wasmnest.test",
                std::slice::from_ref(&file_s),
                FsOps::READ
            )
            .await,
        "批量入口同判据（三条入口不得给出两套答案）"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "硬拒绝不为它弹窗（否则用户每次访问都被问一个已经拒绝过的目标）"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 弹窗 payload 带**弹出时**的档位（前端据此决定给不给「记住」）
///
/// 走真实弹窗链路：判定 → emit → 应答。「允许本次」一次性放行不落账。
#[tokio::test]
async fn prompt_payload_carries_the_frozen_strategy() {
    let (checker, log) = promptable_checker(Duration::from_secs(30)).await;
    let dir = fixture_dir("fs-auth-prompt-strategy");
    let file = dir.join("data.jsonl");
    std::fs::write(&file, b"x").unwrap();
    let file_s = file.to_string_lossy().to_string();

    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::AlwaysAsk).await;
    let (allowed, ()) = tokio::join!(
        checker.check("com.wasmnest.test", &file_s, FsOp::Read),
        async {
            let prompt = wait_for_prompt(&log).await;
            assert_eq!(
                prompt["strategy"], "always_ask",
                "弹窗必须自报弹出时的档位（前端据此渲染决定集）"
            );
            assert_eq!(prompt["operation"], "read");
            let request_id = prompt["requestId"].as_str().expect("requestId").to_string();
            checker.respond(&request_id, FsDecision::AllowOnce).await;
        }
    );
    assert!(allowed, "「允许本次」必须放行");
    assert!(
        checker
            .auth_records()
            .records_for_match("com.wasmnest.test", AuthResource::Fs)
            .await
            .unwrap()
            .is_empty(),
        "一次性放行不落账（记住才是落账动作）"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "应答后 pending 必须清空"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 弹窗展示的路径 = 判定时的规范路径（2026-11-09 审核 2.3）
///
/// 旧实现把插件给的**原始串**入队 / 发给前端、却按规范路径判定，用户看到的
/// 目标与实际要授予的目标可能不是同一个（路径里任一符号链接可把授予引到别处）。
/// 本条锁住：弹窗 payload 与落账记录都必须是 canonical 后的目标。
#[cfg(unix)]
#[tokio::test]
async fn prompt_payload_and_landed_record_use_the_canonical_path() {
    let (checker, log) = promptable_checker(Duration::from_secs(30)).await;
    let dir = fixture_dir("fs-auth-prompt-canonical");
    let real = dir.join("real.txt");
    std::fs::write(&real, b"x").unwrap();
    let link = dir.join("link.txt");
    std::fs::remove_file(&link).ok();
    std::os::unix::fs::symlink(&real, &link).expect("symlink fixture");
    let requested = link.to_string_lossy().to_string();
    let expected = real.to_string_lossy().to_string();

    let (allowed, ()) = tokio::join!(
        checker.check("com.wasmnest.test", &requested, FsOp::Read),
        async {
            let prompt = wait_for_prompt(&log).await;
            assert_eq!(
                prompt["path"].as_str(),
                Some(expected.as_str()),
                "弹窗展示必须是规范化路径，而不是插件给的链接串"
            );
            let request_id = prompt["requestId"].as_str().expect("requestId").to_string();
            checker
                .respond(&request_id, FsDecision::AllowRemember)
                .await;
        }
    );
    assert!(allowed, "用户同意后应放行");
    let records = fs_records(&checker, "com.wasmnest.test").await;
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].target, expected,
        "落账目标必须与弹窗展示的是同一个规范路径"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 弹窗期间换链 ⇒ 授权不落到新目标（fail-closed，2026-11-09 审核 2.3）
///
/// 请求路径在判定时是 `dir/target/file.txt`（canonical）。等待应答期间把
/// `dir/target` 换成指向 `dir/evil` 的链接：再次规范化会得到另一个目标
/// ——这正是「用户同意的是展现在他眼前的那一个」的 TOCTOU 窗口。
#[cfg(unix)]
#[tokio::test]
async fn swapped_target_during_prompt_is_denied_and_not_landed() {
    let (checker, log) = promptable_checker(Duration::from_secs(30)).await;
    let dir = fixture_dir("fs-auth-prompt-swap");
    let target = dir.join("target");
    let evil = dir.join("evil");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(&evil).unwrap();
    std::fs::write(target.join("file.txt"), b"ok").unwrap();
    std::fs::write(evil.join("file.txt"), b"evil").unwrap();
    let requested = target.join("file.txt").to_string_lossy().to_string();

    let (allowed, ()) = tokio::join!(
        checker.check("com.wasmnest.test", &requested, FsOp::Read),
        async {
            let prompt = wait_for_prompt(&log).await;
            // 应答前换链：target 目录 → evil 目录
            std::fs::remove_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&evil, &target).expect("swap symlink");
            let request_id = prompt["requestId"].as_str().expect("requestId").to_string();
            checker
                .respond(&request_id, FsDecision::AllowRemember)
                .await;
        }
    );

    assert!(!allowed, "换链后的目标不得放行");
    assert!(
        fs_records(&checker, "com.wasmnest.test").await.is_empty(),
        "换链后的目标不得落账（否则授权被静默扩大到新目标）"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "拒绝后 pending 必须清空"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 已等待应答的弹窗按**弹出时**的旧策略走完，不半途改口径
///
/// 两个方向都锁：
/// ① 弹出时默认档 → 等待期间档位被改成「总是询问」，这个弹窗的「记住」仍落账
///    （用户看到的按钮就是那个口径）；
/// ② 弹出时总是询问 → 等待期间改回默认档，越界的 `allow_remember` 仍按一次性
///    放行处理（该弹窗根本没给「记住」按钮，落一条此后没人读的记录只会造成两处口径）。
#[tokio::test]
async fn pending_prompt_keeps_the_strategy_it_was_raised_with() {
    // ① 弹出时默认档 → 记住照落
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-prompt-frozen-default");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"x").unwrap();
    let file_s = file.to_string_lossy().to_string();

    let _rx = seed_pending(
        &checker,
        "req-frozen-default",
        "com.wasmnest.test",
        vec![file_s],
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
        AuthStrategy::Default,
    )
    .await;
    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::AlwaysAsk).await;
    checker
        .respond("req-frozen-default", FsDecision::AllowRemember)
        .await;
    assert_eq!(
        checker
            .auth_records()
            .records_for_match("com.wasmnest.test", AuthResource::Fs)
            .await
            .unwrap()
            .len(),
        1,
        "弹出时是默认档：等待期间改档不得抹掉这个弹窗的「记住」语义"
    );

    // ② 弹出时总是询问 → 越界的 allow_remember 降级为一次性放行（不落账）
    let checker = headless_checker().await;
    let dir2 = fixture_dir("fs-auth-prompt-frozen-ask");
    let file2 = dir2.join("b.txt");
    std::fs::write(&file2, b"x").unwrap();

    let rx = seed_pending(
        &checker,
        "req-frozen-ask",
        "com.wasmnest.test",
        vec![file2.to_string_lossy().to_string()],
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
        AuthStrategy::AlwaysAsk,
    )
    .await;
    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::Default).await;
    checker
        .respond("req-frozen-ask", FsDecision::AllowRemember)
        .await;
    assert!(
        rx.await.expect("reply"),
        "降级方向仍是放行（用户点的是允许）"
    );
    assert!(
        checker
            .auth_records()
            .records_for_match("com.wasmnest.test", AuthResource::Fs)
            .await
            .unwrap()
            .is_empty(),
        "该弹窗没提供「记住」：不得落一条此后不会被读到的记录"
    );
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}

/// 正例：「以后都拒绝」落 deny 记录，该目标与其子树此后被直接拒绝
///
/// 变异判据：把 `respond` 里的 `DenyAlways` 分支改成不落账（或落成 allow），
/// 本条转红。
#[tokio::test]
async fn deny_always_lands_a_deny_record_covering_the_subtree() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-deny-always");
    let inside = dir.join("secret.txt");
    std::fs::write(&inside, b"x").unwrap();

    let rx = seed_pending(
        &checker,
        "req-deny-always",
        "com.wasmnest.test",
        vec![dir.to_string_lossy().to_string()],
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
        AuthStrategy::Default,
    )
    .await;
    checker
        .respond("req-deny-always", FsDecision::DenyAlways)
        .await;

    assert!(!rx.await.expect("reply"), "「以后都拒绝」当次也是拒绝");
    let rows = checker
        .auth_records()
        .records_for_match("com.wasmnest.test", AuthResource::Fs)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "同一目标只落一行 deny");
    assert_eq!(rows[0].effect, AUTH_EFFECT_DENY);
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &inside, FsOps::READ)
            .await,
        NoDialogDecision::Denied,
        "deny 记录覆盖子树（后续访问不再弹窗）"
    );
    assert!(checker.pending_requests.lock().await.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

/// 反例：「拒绝」（不带「以后」）不落任何记录 —— 下次访问重新询问
#[tokio::test]
async fn plain_deny_leaves_no_record_and_asks_again() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-deny-once");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"x").unwrap();

    let rx = seed_pending(
        &checker,
        "req-deny-once",
        "com.wasmnest.test",
        vec![file.to_string_lossy().to_string()],
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
        AuthStrategy::Default,
    )
    .await;
    checker.respond("req-deny-once", FsDecision::Deny).await;

    assert!(!rx.await.expect("reply"));
    assert!(
        checker
            .auth_records()
            .records_for_match("com.wasmnest.test", AuthResource::Fs)
            .await
            .unwrap()
            .is_empty(),
        "一次性拒绝不落账"
    );
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ)
            .await,
        NoDialogDecision::Ask(AuthStrategy::Default),
        "下次访问仍进询问（拒绝 ≠ 以后都拒绝）"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 边界：无应答超时 → 按拒绝且**不落任何记录**（超时不是用户的表态）
///
/// 超时上限在测试里调小（生产固定 30s），但这**不是**把契约放宽：等 30 秒
/// 验不了这条契约，而「超时也落账」会把系统的沉默记成用户的拒绝决定。
#[tokio::test]
async fn prompt_timeout_denies_without_recording() {
    let (checker, log) = promptable_checker(Duration::from_millis(80)).await;
    let dir = fixture_dir("fs-auth-timeout");
    let file = dir.join("data.jsonl");
    std::fs::write(&file, b"x").unwrap();

    assert!(
        !checker
            .check("com.wasmnest.test", &file.to_string_lossy(), FsOp::Read)
            .await,
        "无应答超时按拒绝"
    );
    assert!(
        !log.lock().expect("emit log poisoned").is_empty(),
        "前置：确实弹过窗（否则「超时」恒真）"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "超时必须清掉 pending（否则泄漏到下一次判定）"
    );
    assert!(
        checker
            .auth_records()
            .records_for_match("com.wasmnest.test", AuthResource::Fs)
            .await
            .unwrap()
            .is_empty(),
        "超时不落任何记录"
    );
    std::fs::remove_dir_all(&dir).ok();
}
