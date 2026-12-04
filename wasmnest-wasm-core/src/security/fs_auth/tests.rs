//! 单元测试面（从 `fs_auth.rs` 内联 `mod tests` 抽出，issue #18）
//!
//! 模块路径与内联形态等价（`security::fs_auth::tests`），私有项可见性不变。

use super::*;
use crate::db::Database;
use crate::storage::PluginStorage;
use std::sync::Arc;

/// 校验器共用的内存库（生产初始化跑一遍：迁移被破坏时本模块用例随之变红）
fn checker_storage() -> Arc<PluginStorage> {
    let db = Database::new(&std::path::Path::new(":memory:")).unwrap();
    db.init_schema().unwrap();
    // Mutex 为 tokio::sync::Mutex（super::* 引入），与 PluginStorage 签名一致
    Arc::new(PluginStorage::new(Arc::new(std::sync::Mutex::new(db))))
}

/// 内存数据库 + 无投递口（None）的校验器：无法弹窗，未授权路径应保守拒绝
///
/// 默认空豁免表（豁免表宿主注入，测试默认无豁免）——普通用例
/// 语义与旧「无清单条目插件」一致；first-party 专项用例改用
/// [`first_party_checker`]（注入测试表）。
async fn headless_checker() -> FsAuthChecker {
    FsAuthChecker::new(checker_storage(), None, Vec::new())
}

/// first-party 专项用例的校验器：注入**测试特制**豁免表（中性 plugin_id，
/// 不携带产品 wire——wasm-core 连测试也不得持产品清单；
/// 目录形态与 lib 真源清单一致，验证的是判定机制而非产品绑定）
async fn first_party_checker() -> FsAuthChecker {
    FsAuthChecker::new(checker_storage(), None, test_first_party_table())
}

/// 测试特制豁免表（目录形态 = lib `first_party_dirs.rs` 真源清单的镜像；
/// 插件 id 中性化——判定逻辑与插件名无关）
fn test_first_party_table() -> Vec<(&'static str, Vec<TrustedDir>)> {
    vec![
        (
            "test.agent-hub",
            vec![
                TrustedDir::Home(".agents"),
                TrustedDir::Home(".claude/skills"),
                TrustedDir::Home(".pi/agent/skills"),
                TrustedDir::Home(".wasmnest/agent-hub/runs"),
            ],
        ),
        (
            "test.bedcode",
            vec![
                TrustedDir::ProjectSegment(".claude"),
                TrustedDir::ProjectSegment(".codex"),
                TrustedDir::ProjectSegment(".pi"),
                TrustedDir::ProjectSegment(".opencode"),
            ],
        ),
    ]
}

/// 捕获的弹窗事件（`(event, payload)`）
///
/// 闭包是同步 `Fn`（投递口不允许 await），故用 std Mutex：临界区只有 push，
/// 不跨 await 持锁。
type EmittedLog = Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>;

/// 可弹窗的校验器（注入投递口）＋捕获事件，超时可调小
///
/// 用**真实弹窗链路**替代「手工塞 pending」：档位 → 弹窗 payload → 应答 / 超时
/// 的契约必须在同一条链上验（只测纯函数的教训：落账粒度一类的
/// 变异会全绿）。
async fn promptable_checker(timeout: Duration) -> (FsAuthChecker, EmittedLog) {
    let log: EmittedLog = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = log.clone();
    let emit: PromptEmitter = Arc::new(move |event: &str, payload: serde_json::Value| {
        captured
            .lock()
            .expect("emit log poisoned")
            .push((event.to_string(), payload));
        Ok(())
    });
    (
        FsAuthChecker::with_emitter(checker_storage(), Some(emit), Vec::new())
            .with_prompt_timeout(timeout),
        log,
    )
}

/// 等弹窗 payload 出现（真实链路：判定 → emit → 待应答）
async fn wait_for_prompt(log: &EmittedLog) -> serde_json::Value {
    for _ in 0..400 {
        if let Some(payload) = log
            .lock()
            .expect("emit log poisoned")
            .last()
            .map(|(_, p)| p.clone())
        {
            return payload;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("no fs-auth prompt was emitted");
}

/// canonical 后的临时目录根：`matched_layer` 收的是生产形态（已 canonicalize）路径，
/// 拿未规范化的 `temp_dir()` 比对会因符号链接（macOS `/var` → `/private/var`）
/// 让前缀与段名判定错位，测出与实现无关的红
fn canonical_temp_dir() -> PathBuf {
    std::fs::canonicalize(std::env::temp_dir()).expect("temp dir must be canonicalizable")
}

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

// ==================== 内容 URI（Android SAF） ====================

/// SAF 树 URI 字面量（移动系统目录选择器的真实产物形状）
const SAF_TREE_URI: &str =
    "content://com.android.externalstorage.documents/tree/primary%3A%E8%91%AC%E9%80%81%E7%9A%84%E8%8A%99%E8%8E%89%E8%8E%B2";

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

/// #40 / P0-1 回归锁：`..` 必须被**解析**掉，而不是当作普通组件留在结果里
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

/// #40 / P0-1 回归锁（符号链接 × `..`）：词法回退把游标带回已存在段后，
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

/// #40 / P0-1 回归锁：一个 `fs:write` 目录授权不得写到目录外（读 / 写 / 删三向）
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

// ==================== 系统选择器授权（`host-platform.pick-*` 的结果门）====================

/// 在临时目录下建一个夹具目录，返回其 canonical 路径
fn fixture_dir(tag: &str) -> PathBuf {
    let dir = canonical_temp_dir().join(tag);
    std::fs::create_dir_all(&dir).expect("fixture dir");
    dir
}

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

// ==================== 授权记录按操作拆分（读 / 写） ====================

/// 手工入队一个待应答请求（`strategy` = 该弹窗**弹出时**的档位）
///
/// 绝大多数用例请走 [`promptable_checker`] 的真实弹窗链路；本入口留给
/// 「弹窗已弹出、档位随后被改」这类必须构造特定 pending 状态的场景。
#[allow(clippy::too_many_arguments)]
async fn seed_pending(
    checker: &FsAuthChecker,
    request_id: &str,
    plugin_id: &str,
    paths: Vec<String>,
    ops: FsOps,
    scope: GrantScope,
    origin: AuthOrigin,
    strategy: AuthStrategy,
) -> oneshot::Receiver<bool> {
    let (tx, rx) = oneshot::channel();
    checker.pending_requests.lock().await.push(PendingRequest {
        request_id: request_id.to_string(),
        plugin_id: plugin_id.to_string(),
        paths,
        ops,
        grant_scope: scope,
        origin,
        strategy,
        reply_tx: tx,
    });
    rx
}

/// 走真实 `respond` 落账（等价于用户在弹出的授权框里点「允许 + 记住」）
async fn grant_via_respond(
    checker: &FsAuthChecker,
    request_id: &str,
    plugin_id: &str,
    path: &str,
    ops: FsOps,
    scope: GrantScope,
    origin: AuthOrigin,
) {
    seed_pending(
        checker,
        request_id,
        plugin_id,
        vec![path.to_string()],
        ops,
        scope,
        origin,
        AuthStrategy::Default,
    )
    .await;
    checker.respond(request_id, FsDecision::AllowRemember).await;
}

/// C5 正例：授权**读**某目录后，对该目录的**写**要再问一次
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

/// C5 续：先授权读、再授权写 → 同一目标一行记录、操作集取并集，读写都不再问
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

/// C5 反例（短路条件）：子树在记录里被显式管理过、但不含本次操作 ⇒ **不回退旧记录**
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

// ==================== 「总是询问」档 + 询问三态 ====================

/// 设文件侧档位（走真源写入面，与设置页控件同一条路）
async fn set_fs_strategy(checker: &FsAuthChecker, plugin_id: &str, strategy: AuthStrategy) {
    checker
        .auth_records()
        .set_strategy(plugin_id, AuthResource::Fs, strategy)
        .await
        .expect("set fs strategy");
}

/// C2 正例 + C12：「总是询问」下已授权目录**仍询问**（跳过 allow 记录），改回默认档即时恢复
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

/// C2 反例（第 0 层判据）：「总是询问」下已有 deny 记录**不再询问**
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

// ==================== 「始终允许」档（免询问放行 + 留痕） ====================

/// 某应用在文件侧的记录行（读模型投影，含来源与操作集）
async fn fs_records(
    checker: &FsAuthChecker,
    plugin_id: &str,
) -> Vec<crate::security::auth_policy::AuthRecord> {
    checker
        .auth_records()
        .overview(plugin_id, "T", Vec::new())
        .await
        .expect("overview")
        .records
}

/// C3 正例：「始终允许」下未覆盖的新目标免询问放行，并以 `source='always_allow'` 落账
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

/// C1/C8：硬闸门不受档位影响——deny 记录优先于「始终允许」，且不产生任何 allow 留痕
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

/// C8 续：路径规范化失败是硬闸门——即使 `always_allow` 也拒，且不落账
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

/// C10 边界：无应答超时 → 按拒绝且**不落任何记录**（超时不是用户的表态）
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
