//! 单元测试面（从 `fs_auth.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`security::fs_auth::tests`），私有项可见性不变。

use super::*;

use crate::storage::PluginStorage;
use std::sync::Arc;

/// 校验器共用的内存存储（KV + 授权账本；不再需要 SQLite）
fn checker_storage() -> Arc<PluginStorage> {
    PluginStorage::test_storage()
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

// ==================== 系统选择器授权（`host-platform.pick-*` 的结果门）====================

/// 在临时目录下建一个夹具目录，返回其 canonical 路径
fn fixture_dir(tag: &str) -> PathBuf {
    let dir = canonical_temp_dir().join(tag);
    std::fs::create_dir_all(&dir).expect("fixture dir");
    dir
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

// ==================== 「总是询问」档 + 询问三态 ====================

/// 设文件侧档位（走真源写入面，与设置页控件同一条路）
async fn set_fs_strategy(checker: &FsAuthChecker, plugin_id: &str, strategy: AuthStrategy) {
    checker
        .auth_records()
        .set_strategy(plugin_id, AuthResource::Fs, strategy)
        .await
        .expect("set fs strategy");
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

#[path = "tests/first_party.rs"]
mod first_party;

#[path = "tests/path.rs"]
mod path;

#[path = "tests/picker.rs"]
mod picker;

#[path = "tests/prompt.rs"]
mod prompt;

#[path = "tests/records.rs"]
mod records;
