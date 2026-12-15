//! fs_auth 单元测试 —— first_party 分组（共享夹具与导入见父模块 `tests.rs`）。

use super::*;

/// 红测本体：**第三方** `fs:read` 插件读任意位置的 `.claude/` 不再免弹窗
///
/// 旧实现按 `.claude/` 子串放行所有插件，`/tmp/x/.claude/settings.json` 这种
/// 攻击者可控位置也免弹窗——「访问未授权目录按需弹窗」的兜底被架空。
/// 无头上下文没有弹窗通道 → 未授权即拒；这正是判据：改造前这里返回 true。
#[tokio::test]
async fn third_party_cannot_silently_read_claude_dir() {
    let checker = headless_checker().await;
    let path = std::env::temp_dir()
        .join(".claude")
        .join("settings.json")
        .to_string_lossy()
        .to_string();
    assert!(
        !checker
            .check_batch("com.wasmnest.test", &[path.clone()], FsOps::READ)
            .await,
        "第三方插件不得静默读 .claude 目录段: {path}"
    );
    assert!(
        !checker.check("com.wasmnest.test", &path, FsOp::Read).await,
        "单路径入口同判据（check 与 check_batch 不能两套答案）"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "拒绝路径不得残留 pending"
    );
}

/// 第一方按归属清单免弹窗：bedcode 写项目集成目录（段名形态）
#[tokio::test]
async fn first_party_project_integration_dirs_stay_silent() {
    let checker = first_party_checker().await;
    for seg in [".claude", ".codex", ".pi", ".opencode"] {
        let path = std::env::temp_dir()
            .join("some-project")
            .join(seg)
            .join("settings.json")
            .to_string_lossy()
            .to_string();
        assert!(
            checker
                .check_batch("test.bedcode", &[path.clone()], FsOps::WRITE)
                .await,
            "会话启动前写项目集成目录是本插件的产品面，不得弹窗: {path}"
        );
    }
}

/// 收紧的另一半：第一方插件**清单外**的路径不再任意放行
///
/// 旧「插件白名单 = 任意路径免弹窗」把 bedcode / file-transfer 变成
/// 全盘可读可写；改造后它们与第三方一样只覆盖到具名目录，其余走弹窗 + 记住。
#[tokio::test]
async fn first_party_outside_declared_dirs_requires_grant() {
    let checker = first_party_checker().await;
    let outside = std::env::temp_dir()
        .join("home-not-declared")
        .join("secrets.env")
        .to_string_lossy()
        .to_string();
    for plugin in ["test.bedcode", "test.agent-hub"] {
        assert!(
            !checker
                .check_batch(plugin, &[outside.clone()], FsOps::READ)
                .await,
            "{plugin} 读清单外路径必须走授权，不得免弹窗"
        );
    }
    // file-transfer 的白名单条目已删：它一个 fs 原语都不调（走 peer-net），
    // 留着特权只剩风险没有收益
    assert!(
        !checker
            .check_batch("com.wasmnest.file-transfer", &[outside], FsOps::READ)
            .await,
        "file-transfer 不再享有 fs 特权（零消费者）"
    );
}

/// 清单判据表（可注入 home 的纯函数面，逐形态锁边界）
#[test]
fn first_party_dir_rules_match_segments_and_home_prefixes() {
    let home = std::path::Path::new("/home/u");
    let p = |s: &str| std::path::PathBuf::from(s);
    // 判定逻辑与插件名无关：注入测试表（中性 id，形态与 lib 真源清单一致）
    let table = test_first_party_table();

    // Home 形态：家目录下按组件前缀命中，相邻命名与「别处的同名目录」都不命中
    assert!(first_party_dir_matches_with_home(
        &table,
        "test.agent-hub",
        &p("/home/u/.agents/skills/x/SKILL.md"),
        Some(home)
    ));
    assert!(first_party_dir_matches_with_home(
        &table,
        "test.agent-hub",
        &p("/home/u/.claude/skills/a.md"),
        Some(home)
    ));
    assert!(
        !first_party_dir_matches_with_home(
            &table,
            "test.agent-hub",
            &p("/home/u/.claude/settings.json"),
            Some(home)
        ),
        "test.agent-hub 只拿到 skills 子树，不是整个 ~/.claude"
    );
    // 自身数据根下的输出目录（判据 ②）：runs 子树任一层放行，
    // 但仅限 runs/——统计库（同数据根下非 runs）不走豁免
    assert!(first_party_dir_matches_with_home(
        &table,
        "test.agent-hub",
        &p("/home/u/.wasmnest/agent-hub/runs/skills-scan-3.log"),
        Some(home)
    ));
    assert!(first_party_dir_matches_with_home(
        &table,
        "test.agent-hub",
        &p("/home/u/.wasmnest/agent-hub/runs/a/b/c.log"),
        Some(home)
    ));
    assert!(
        !first_party_dir_matches_with_home(
            &table,
            "test.agent-hub",
            &p("/home/u/.wasmnest/agent-hub/stats.db"),
            Some(home)
        ),
        "豁免只到 runs/ 子目录，同一数据根下的其他文件不放开"
    );
    assert!(!first_party_dir_matches_with_home(
        &table,
        "test.agent-hub",
        &p("/home/u/.wasmnest/agent-hubx/runs/x.log"),
        Some(home)
    ));
    assert!(!first_party_dir_matches_with_home(
        &table,
        "test.agent-hub",
        &p("/home/other/.agents/x"),
        Some(home)
    ));
    assert!(
        !first_party_dir_matches_with_home(
            &table,
            "test.agent-hub",
            &p("/home/u/.agentsx/y"),
            Some(home)
        ),
        "组件边界：前缀不得吃掉相邻目录名"
    );
    // 取不到 home → Home 形态不放开（绝不退化成「任意位置的 .agents 段」）
    assert!(!first_party_dir_matches_with_home(
        &table,
        "test.agent-hub",
        &p("/home/u/.agents/skills/x"),
        None
    ));

    // ProjectSegment 形态：段名全等，非子串
    assert!(first_party_dir_matches_with_home(
        &table,
        "test.bedcode",
        &p("/srv/proj/.claude/hooks/x.py"),
        None
    ));
    assert!(
        first_party_dir_matches_with_home(&table, "test.bedcode", &p("/srv/proj/.claude"), None),
        "集成目录本身（read_dir / 建目录）也要覆盖"
    );
    assert!(
        !first_party_dir_matches_with_home(
            &table,
            "test.bedcode",
            &p("/srv/proj/.claudex/a"),
            None
        ),
        "子串不得放过相邻段名"
    );
    assert!(!first_party_dir_matches_with_home(
        &table,
        "test.bedcode",
        &p("/srv/proj/x.claude/a"),
        None
    ));
    // 收紧的本体：会话项目根本身**不在**清单里（今天它免弹窗 = 全盘可读）
    assert!(
        !first_party_dir_matches_with_home(
            &table,
            "test.bedcode",
            &p("/srv/proj/src/main.rs"),
            None
        ),
        "项目根文件浏览须走弹窗 + 记住，不再有任意路径特权"
    );

    // 未列入清单的插件：一律不放开
    for id in [
        "com.wasmnest.test",
        "com.wasmnest.ai-chatbox",
        "com.example.third",
    ] {
        assert!(
            !first_party_dir_matches_with_home(
                &table,
                id,
                &p("/home/u/.claude/settings.json"),
                Some(home)
            ),
            "{id} 不在第一方清单里"
        );
    }
}

/// 投影完备性：注入表里每一条都被导出，且顺序一致（机制面）
///
/// 少一条 = 授权管理界面看不见一项免询问特权（不可见特权正是要避免的）；
/// 顺序一致 = 界面渲染顺序与审计面（清单本身）可逐行对照。
/// 产品清单的 well-formed 审计（条目非空 / id 不重复 / 只放第一方 / 已知消费者
/// 不变）随清单出厂迁移 lib（`src-tauri/src/first_party_dirs.rs` 模块测试）。
#[test]
fn first_party_projection_covers_every_listed_dir() {
    let table = test_first_party_table();
    let listed: Vec<(&str, &str)> = table
        .iter()
        .flat_map(|(id, dirs)| {
            dirs.iter().map(move |d| {
                (
                    *id,
                    match d {
                        TrustedDir::Home(rel) => *rel,
                        TrustedDir::ProjectSegment(seg) => *seg,
                    },
                )
            })
        })
        .collect();
    let projected: Vec<(&str, &str)> = FsAuthChecker::new(checker_storage(), None, table)
        .first_party_trusted_dirs()
        .iter()
        .map(|entry| (entry.plugin_id, entry.value))
        .collect();
    assert_eq!(
        projected, listed,
        "投影必须与清单逐条对齐（少一条即界面上少一项可见特权）"
    );
}

/// 撤销：删 allow + 落 deny ⇒ 该目标与其子树**直接拒绝**，
/// 且 deny 优先于第一方免询问目录（第 0 层的判据）
#[tokio::test]
async fn revoke_records_deny_that_wins_over_first_party_dir() {
    let checker = first_party_checker().await;
    let base = canonical_temp_dir();
    let project = base.join("fs-auth-revoke-proj");
    let claude = project.join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    let target = claude.join("settings.json");
    let target_s = target.to_string_lossy().to_string();
    // 第一方清单覆盖的目录：撤销前免弹窗（否则本用例恒真）
    assert!(
        checker.check("test.bedcode", &target_s, FsOp::Write).await,
        "前置：第一方集成目录本来免弹窗"
    );

    checker
        .auth_records()
        .deny(
            "test.bedcode",
            AuthResource::Fs,
            &claude.to_string_lossy(),
            AuthRecordSource::UserDeny,
        )
        .await
        .expect("revoke");

    assert!(
        !checker.check("test.bedcode", &target_s, FsOp::Write).await,
        "硬拒绝记录必须优先于第一方免询问目录（撤销后访问被直接拒绝）"
    );
    assert!(
        !checker.check("test.bedcode", &target_s, FsOp::Read).await,
        "deny 是整目标硬拒绝：读同样被拒"
    );
    let sibling = claude.join("hooks/x.py");
    assert!(
        !checker
            .check("test.bedcode", &sibling.to_string_lossy(), FsOp::Read)
            .await,
        "deny 覆盖子树"
    );
    assert!(
        checker.pending_requests.lock().await.is_empty(),
        "deny 命中不得为它弹窗"
    );
    std::fs::remove_dir_all(&project).ok();
}

/// 撤销的**两种出口**都要通——落 deny ⇒ 第一方免询问失效；移除该 deny
/// ⇒ 第一方免询问恢复（「两种意图都有出口」的判据）
///
/// 变异判据：`remove_deny` 若顺手删了同目标的 allow 行、或只删一半，本条的后半段
/// 转红（恢复后仍被拒 = 用户失去「反悔」的出口）。
#[tokio::test]
async fn removing_the_revoke_record_restores_the_first_party_exemption() {
    let checker = first_party_checker().await;
    let project = canonical_temp_dir().join("fs-auth-revoke-restore");
    let claude = project.join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    let target = claude.join("settings.json");
    std::fs::write(&target, b"{}").unwrap();
    let target_s = target.to_string_lossy().to_string();
    let dir_s = claude.to_string_lossy().to_string();

    // 撤销：走与界面完全相同的写面（`revoke` = 删 allow + 落 deny）
    assert!(
        checker.check("test.bedcode", &target_s, FsOp::Read).await,
        "前置：第一方集成目录本来免弹窗"
    );
    checker
        .auth_records()
        .revoke("test.bedcode", AuthResource::Fs, &dir_s)
        .await
        .expect("revoke");
    assert!(
        !checker.check("test.bedcode", &target_s, FsOp::Read).await,
        "撤销后该目录被硬拒绝"
    );

    // 另一出口：移除撤销记录 → 回到「第一方免询问」层（而非落到弹窗）
    let removed = checker
        .auth_records()
        .remove_deny("test.bedcode", AuthResource::Fs, &dir_s)
        .await
        .expect("remove deny");
    assert_eq!(
        removed, 1,
        "移除出口必须真删一行（0 = 界面上按钮点了没反应）"
    );
    assert_eq!(
        checker
            .decide_without_dialog("test.bedcode", &target, FsOps::READ)
            .await,
        NoDialogDecision::Allowed(FsGrantLayer::FirstPartyDir),
        "移除撤销记录后第一方免询问必须恢复（档位 / 记录层都不是它）"
    );
    assert!(checker.check("test.bedcode", &target_s, FsOp::Read).await);
    std::fs::remove_dir_all(&project).ok();
}

/// 第一方免询问项**不受档位影响**（档位管不着这批内置特权）
///
/// 「总是询问」若把第一方层也失效，agent-hub 同步一次技能就要用户点 N 次——
/// 那张表存在的唯一理由（免掉 N 次点击）就被架空了。撤销它只能靠 deny 记录
/// （见上一条：deny 优先于第一方层）。
#[tokio::test]
async fn always_ask_does_not_reopen_first_party_dirs() {
    let checker = first_party_checker().await;
    let project = canonical_temp_dir().join("fs-auth-ask-firstparty");
    let target = project.join(".claude").join("settings.json");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, b"{}").unwrap();

    set_fs_strategy(&checker, "test.bedcode", AuthStrategy::AlwaysAsk).await;
    assert_eq!(
        checker
            .decide_without_dialog("test.bedcode", &target, FsOps::WRITE)
            .await,
        NoDialogDecision::Allowed(FsGrantLayer::FirstPartyDir),
        "第一方集成目录在总是询问档下仍免弹窗"
    );
    assert!(
        checker
            .check("test.bedcode", &target.to_string_lossy(), FsOp::Write)
            .await
    );
    std::fs::remove_dir_all(&project).ok();
}
