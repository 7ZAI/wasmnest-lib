//! fs_auth 单元测试 —— records 分组（共享夹具与导入见父模块 `tests.rs`）。

use super::*;

/// 正例：授权**读**某目录后，对该目录的**写**要再问一次
///
/// 无头上下文没有弹窗通道，「再问一次」在这里的表现是 `check(write) == false`
/// 且免弹窗判定未命中任何层（→ 走到弹窗层）。变异判据：把记录匹配的操作集检查
/// 去掉（读授权即覆盖写），本条转红。
#[tokio::test]
async fn read_grant_asks_again_for_write() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ops-read-only");
    let file = dir.join("data.jsonl");
    let file_s = file.to_string_lossy().to_string();

    grant_via_respond(
        &checker,
        "req-read",
        "com.wasmnest.test",
        &file_s,
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
    )
    .await;

    // 读：命中记录层 → 静默放行（无头上下文能返回 true 只可能是免弹窗层命中）
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await,
        "授权读之后读必须静默放行"
    );
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ)
            .await,
        NoDialogDecision::Allowed(FsGrantLayer::RecordGrant)
    );
    // 写：记录不含写 → 免弹窗层未命中 → 弹窗（无头 → 拒）
    assert!(
        !checker
            .check("com.wasmnest.test", &file_s, FsOp::Write)
            .await,
        "授权读之后写必须再问一次，不得静默放行"
    );
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::WRITE)
            .await,
        NoDialogDecision::Ask(AuthStrategy::Default),
        "记录命中但操作集不含写：不得报出任何放行层"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "拒绝路径不得残留 pending"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 续：先授权读、再授权写 → 同一目标一行记录、操作集取并集，读写都不再问
#[tokio::test]
async fn write_grant_merges_into_read_record() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ops-merge");
    let file = dir.join("data.jsonl");
    let file_s = file.to_string_lossy().to_string();

    grant_via_respond(
        &checker,
        "req-read",
        "com.wasmnest.test",
        &file_s,
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
    )
    .await;
    grant_via_respond(
        &checker,
        "req-write",
        "com.wasmnest.test",
        &file_s,
        FsOps::WRITE,
        GrantScope::Exact,
        AuthOrigin::Fs,
    )
    .await;

    let rows = checker
        .auth_records()
        .records_for_match("com.wasmnest.test", AuthResource::Fs)
        .await
        .expect("read records");
    assert_eq!(rows.len(), 1, "同一目标只留一行记录（操作集并集）");
    assert_eq!(rows[0].ops, vec!["read".to_string(), "write".to_string()]);

    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await
    );
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Write)
            .await,
        "读写都授权过之后写不再问"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 反例（短路条件）：子树在记录里被显式管理过、但不含本次操作 ⇒ **不回退旧记录**
///
/// 变异判据（指定的变异自检）：把 `decide_without_dialog` 的
/// `Some(_) => Ask` 反转成「继续回退旧记录」——旧记录是读写都授权的，
/// 于是这里的写会被旧记录放行，本条转红。
#[tokio::test]
async fn record_without_op_short_circuits_legacy_fallback() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ops-shortcircuit");
    let file = dir.join("data.jsonl");
    std::fs::write(&file, b"x").expect("write fixture");
    let file_s = file.to_string_lossy().to_string();
    let dir_s = dir.to_string_lossy().to_string();

    // 旧记录：同一目录（视作读写都授权）——存量用户的常见状态
    checker
        .seed_legacy_granted_path("com.wasmnest.test", &dir_s)
        .await
        .unwrap();
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Write)
            .await,
        "前置：只有旧记录时写是可放行的（否则本用例恒真）"
    );

    // 新记录：同一目录只授了读 → 该子树从此由新表说了算
    grant_via_respond(
        &checker,
        "req-read",
        "com.wasmnest.test",
        &dir_s,
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
    )
    .await;

    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await,
        "记录覆盖读 → 读静默放行"
    );
    assert!(
        !checker
            .check("com.wasmnest.test", &file_s, FsOp::Write)
            .await,
        "记录命中且不含写时不得回退旧记录（旧记录对该子树作废）"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 存量零感知：**只有**旧记录的目录，读写都照常放行（不回退成「先问一次」）
#[tokio::test]
async fn legacy_only_grant_covers_read_and_write() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ops-legacy");
    let file = dir.join("legacy.jsonl");
    std::fs::write(&file, b"x").expect("write fixture");
    let file_s = file.to_string_lossy().to_string();

    checker
        .seed_legacy_granted_path("com.wasmnest.test", &dir.to_string_lossy())
        .await
        .unwrap();

    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await
    );
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Write)
            .await,
        "旧记录没有操作维度 → 视作读写都授权"
    );
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ_WRITE)
            .await,
        NoDialogDecision::Allowed(FsGrantLayer::LegacyGrant)
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 选择器入口的落账口径是**读写**：用户点头的是「这个目录可以用」
///
/// 走真实 `authorize_picked` 落账链（`respond` + `GrantScope::Directory`），
/// 之后对该目录的写不再弹窗——与旧版无操作维度时逐字一致。
#[tokio::test]
async fn picker_grant_records_read_write_ops() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ops-picker");
    let a = dir.join("a.txt");
    std::fs::write(&a, b"x").expect("write fixture");

    grant_via_respond(
        &checker,
        "req-pick",
        "com.wasmnest.test",
        &a.to_string_lossy(),
        FsOps::READ_WRITE,
        GrantScope::Directory,
        AuthOrigin::Picker,
    )
    .await;

    let rows = checker
        .auth_records()
        .records_for_match("com.wasmnest.test", AuthResource::Fs)
        .await
        .expect("read records");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].target,
        std::fs::canonicalize(&dir)
            .unwrap()
            .to_string_lossy()
            .to_string(),
        "记录目标 = 规范化后的目录（文件选择器按所在目录落账）"
    );
    assert_eq!(rows[0].ops, vec!["read".to_string(), "write".to_string()]);

    let sibling = dir.join("b.txt");
    std::fs::write(&sibling, b"y").expect("write fixture");
    assert!(
        checker
            .check("com.wasmnest.test", &sibling.to_string_lossy(), FsOp::Write)
            .await,
        "选择器授权之后同目录的写不再弹窗"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 批量入口按**本次请求的操作集**判定（不是固定读、也不是读授权即读写）
///
/// 变异判据：`check_batch` 若把操作集写死成读（或忽略参数），`READ_WRITE` 那一档
/// 会被只读记录放行，本条转红。
#[tokio::test]
async fn batch_entry_uses_request_ops() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ops-batch");
    let file = dir.join("data.jsonl");
    std::fs::write(&file, b"x").expect("write fixture");
    let file_s = file.to_string_lossy().to_string();

    grant_via_respond(
        &checker,
        "req-read",
        "com.wasmnest.test",
        &dir.to_string_lossy(),
        FsOps::READ,
        GrantScope::Exact,
        AuthOrigin::Fs,
    )
    .await;

    assert!(
        checker
            .check_batch(
                "com.wasmnest.test",
                std::slice::from_ref(&file_s),
                FsOps::READ
            )
            .await,
        "记录覆盖读 → 读批次静默放行"
    );
    assert!(
        !checker
            .check_batch(
                "com.wasmnest.test",
                std::slice::from_ref(&file_s),
                FsOps::WRITE
            )
            .await,
        "只授读的目录不得放行写批次"
    );
    assert!(
        !checker
            .check_batch(
                "com.wasmnest.test",
                std::slice::from_ref(&file_s),
                FsOps::READ_WRITE
            )
            .await,
        "读写批次要求记录同时覆盖两种能力（覆盖关系不是「有交集即放行」）"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 批量入口（`check_batch`）与单路径入口共用操作集判据：批里任一路径被 deny
/// 命中 → 整批失败且不弹窗
#[tokio::test]
async fn batch_denied_by_deny_record_without_dialog() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-ops-batch-deny");
    let file = dir.join("x.txt");
    std::fs::write(&file, b"x").expect("write fixture");

    checker
        .auth_records()
        .deny(
            "com.wasmnest.test",
            AuthResource::Fs,
            &dir.to_string_lossy(),
            AuthRecordSource::UserDeny,
        )
        .await
        .expect("revoke");

    assert!(
        !checker
            .check_batch(
                "com.wasmnest.test",
                &[file.to_string_lossy().to_string()],
                FsOps::READ_WRITE
            )
            .await,
        "被硬拒绝的路径不得靠批量入口放行"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "硬拒绝路径不参与弹窗"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 正例：「始终允许」下未覆盖的新目标免询问放行，并以 `source='always_allow'` 落账
///
/// 变异判据（指定的变异自检）：把档位映射的 `AlwaysAllow` 改成 `Ask` / `ConsultRecords`
/// （=「始终允许」改回询问）——无头上下文没有弹窗通道，本条的放行断言与层断言一起转红。
#[tokio::test]
async fn always_allow_allows_new_target_and_lands_always_allow_record() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-always-allow");
    let file = dir.join("new.jsonl");
    std::fs::write(&file, b"x").expect("write fixture");
    let file_s = file.to_string_lossy().to_string();

    // 前置：默认档下同一路径在无头上下文被拒（否则本用例恒真）
    assert!(
        !checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await,
        "前置：默认档未覆盖目标必须走询问（无头 → 拒）"
    );

    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::AlwaysAllow).await;
    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ)
            .await,
        NoDialogDecision::Allowed(FsGrantLayer::AlwaysAllow),
        "始终允许档必须报出 always-allow 层（排障要能回答「为什么这次没弹框」）"
    );
    // 无头上下文没有弹窗通道：返回 true 只可能是免弹窗层命中
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await,
        "始终允许档不得再弹窗（不问）"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "免询问放行不得残留 pending"
    );

    // 留痕（免询问也必须落账，否则界面出现不可见空洞）
    let rows = fs_records(&checker, "com.wasmnest.test").await;
    assert_eq!(
        rows.len(),
        1,
        "免询问放行必须以 always_allow 来源落一条记录: {rows:?}"
    );
    assert_eq!(
        rows[0].target, file_s,
        "落账目标是本次请求的路径本身（上溯父目录等于替用户扩大授权）"
    );
    assert_eq!(rows[0].ops, vec!["read".to_string()], "操作集 = 本次请求");
    assert_eq!(
        rows[0].source, "always_allow",
        "来源标记是界面「未经确认」判据"
    );
    assert_eq!(rows[0].effect, "allow");
    std::fs::remove_dir_all(&dir).ok();
}

/// 留痕按目标去重、操作集取并集：同一目标读写各来一次 → 一行 `read+write`
///
/// 变异判据：把落账目标改成父目录 ⇒ 首条断言的目标相等转红；把 `ops` 固定成读写 ⇒
/// 只有读时的 `["read"]` 断言转红（与上一条互为镜像）。
#[tokio::test]
async fn always_allow_dedupes_per_target_and_merges_ops() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-always-allow-dedupe");
    let file = dir.join("data.jsonl");
    std::fs::write(&file, b"x").expect("write fixture");
    let file_s = file.to_string_lossy().to_string();

    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::AlwaysAllow).await;
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await
    );
    assert!(
        checker
            .check("com.wasmnest.test", &file_s, FsOp::Write)
            .await,
        "写目标是另一个未覆盖判定，同样免询问放行"
    );

    let rows = fs_records(&checker, "com.wasmnest.test").await;
    assert_eq!(rows.len(), 1, "同一目标至多一行（目标去重，不记次数）");
    assert_eq!(rows[0].ops, vec!["read".to_string(), "write".to_string()]);

    // 另一个目标另起一行（逐个目标累积 = 该档位的固有语义）
    let sibling = dir.join("other.jsonl");
    std::fs::write(&sibling, b"y").expect("write fixture");
    assert!(
        checker
            .check("com.wasmnest.test", &sibling.to_string_lossy(), FsOp::Read)
            .await
    );
    assert_eq!(
        fs_records(&checker, "com.wasmnest.test").await.len(),
        2,
        "碰过的目标逐个累积进记录（记录是路径前缀，不是整盘授权）"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// 硬闸门不受档位影响——deny 记录优先于「始终允许」，且不产生任何 allow 留痕
///
/// 变异判据：把策略层提到 deny 判定之前 ⇒ 本条「拒绝」断言转红（会变成免询问放行）。
#[tokio::test]
async fn always_allow_still_honours_deny_records() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-always-allow-deny");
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
    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::AlwaysAllow).await;

    assert_eq!(
        checker
            .decide_without_dialog("com.wasmnest.test", &file, FsOps::READ)
            .await,
        NoDialogDecision::Denied,
        "用户说过的「以后都拒绝」优先于免询问放行"
    );
    assert!(
        !checker
            .check("com.wasmnest.test", &file_s, FsOp::Read)
            .await
    );
    assert!(
        fs_records(&checker, "com.wasmnest.test")
            .await
            .iter()
            .all(|r| r.effect == "deny"),
        "被硬拒绝的目标不得留下 always_allow 记录"
    );
    assert!(checker.pending_requests.lock().await.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

/// 续：路径规范化失败是硬闸门——即使 `always_allow` 也拒，且不落账
///
/// `<已存在文件>/..` 的 `file_name()` 为 `None` ⇒ `canonicalize_path` 返回 None，
/// 判定链在进入策略层**之前**就被拦下。变异判据：把规范化失败降级成「用原始路径
/// 继续判定」⇒ 本条的拒绝断言转红（免询问放行把未知路径放进去）。
#[tokio::test]
async fn always_allow_does_not_bypass_path_canonicalization_hard_gate() {
    let checker = headless_checker().await;
    let dir = fixture_dir("fs-auth-always-allow-hardgate");
    let file = dir.join("plain.txt");
    std::fs::write(&file, b"x").expect("write fixture");
    let broken = format!("{}/..", file.to_string_lossy());

    assert!(
        FsAuthChecker::canonicalize_path(&broken).is_none(),
        "前置：该形态必须规范化失败（否则本用例测的不是硬闸门）"
    );

    set_fs_strategy(&checker, "com.wasmnest.test", AuthStrategy::AlwaysAllow).await;
    assert!(
        !checker
            .check("com.wasmnest.test", &broken, FsOp::Read)
            .await,
        "路径规范化失败即拒：任何档位都放行不了"
    );
    assert!(
        !checker
            .is_granted("com.wasmnest.test", &broken, FsOps::READ)
            .await,
        "无弹窗面同判据"
    );
    assert!(
        !checker
            .check_batch(
                "com.wasmnest.test",
                std::slice::from_ref(&broken),
                FsOps::READ
            )
            .await,
        "批量入口同判据"
    );
    assert!(
        fs_records(&checker, "com.wasmnest.test").await.is_empty(),
        "规范化失败的目标不得落账（否则记录里会出现永远匹配不上的脏目标）"
    );
    assert!(checker.pending_requests.lock().await.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}
