//! 单元测试面（从 `security/framework.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`security::framework::tests`），私有项可见性不变。
use super::*;

/// 测试资源：记录各阶段调用顺序，按脚本返回决策
struct FakeAuthorizer {
    kind: ResourceKind,
    declared: AuthDecision,
    approved: AuthDecision,
    enforce: AuthDecision,
    calls: std::sync::Mutex<Vec<&'static str>>,
}

impl ResourceAuthorizer for FakeAuthorizer {
    fn kind(&self) -> ResourceKind {
        self.kind
    }
    fn check_declared(&self, _req: &AuthRequest) -> AuthDecision {
        self.calls.lock().unwrap().push("declared");
        self.declared.clone()
    }
    fn check_approved(&self, _req: &AuthRequest) -> AuthDecision {
        self.calls.lock().unwrap().push("approved");
        self.approved.clone()
    }
    fn enforce(&self, _req: &AuthRequest) -> AuthDecision {
        self.calls.lock().unwrap().push("enforce");
        self.enforce.clone()
    }
}

fn fake(
    declared: AuthDecision,
    approved: AuthDecision,
    enforce: AuthDecision,
) -> (Arc<FakeAuthorizer>, SecurityFramework) {
    let a = Arc::new(FakeAuthorizer {
        kind: ResourceKind::Custom("fake"),
        declared,
        approved,
        enforce,
        calls: std::sync::Mutex::new(Vec::new()),
    });
    let fw = SecurityFramework::new();
    fw.register(a.clone());
    (a, fw)
}

fn req<'a>() -> AuthRequest<'a> {
    AuthRequest {
        plugin_id: "com.wasmnest.test",
        resource: ResourceKind::Custom("fake"),
        operation: "op",
        target: "target",
    }
}

#[test]
fn pipeline_runs_three_stages_in_order() {
    let (a, fw) = fake(
        AuthDecision::Allow,
        AuthDecision::Allow,
        AuthDecision::Allow,
    );
    assert_eq!(fw.authorize(&req()), AuthDecision::Allow);
    assert_eq!(
        *a.calls.lock().unwrap(),
        vec!["declared", "approved", "enforce"]
    );
}

#[test]
fn pipeline_short_circuits_on_declared_deny() {
    let (a, fw) = fake(
        AuthDecision::Deny("未声明".into()),
        AuthDecision::Allow,
        AuthDecision::Allow,
    );
    assert!(matches!(fw.authorize(&req()), AuthDecision::Deny(_)));
    assert_eq!(
        *a.calls.lock().unwrap(),
        vec!["declared"],
        "阶段 1 拒绝后不得进入后续阶段"
    );
}

#[test]
fn pipeline_short_circuits_on_approved_deny() {
    let (a, fw) = fake(
        AuthDecision::Allow,
        AuthDecision::Deny("审批拒绝".into()),
        AuthDecision::Allow,
    );
    assert!(matches!(fw.authorize(&req()), AuthDecision::Deny(_)));
    assert_eq!(*a.calls.lock().unwrap(), vec!["declared", "approved"]);
}

#[test]
fn require_approval_proceeds_to_enforce() {
    let (a, fw) = fake(
        AuthDecision::Allow,
        AuthDecision::RequireApproval,
        AuthDecision::Allow,
    );
    assert_eq!(fw.authorize(&req()), AuthDecision::Allow);
    assert_eq!(
        *a.calls.lock().unwrap(),
        vec!["declared", "approved", "enforce"]
    );
}

/// 决策矩阵：阶段 3 拒绝是最终仲裁——允许×允许×拒绝 → 拒绝，
/// 且拒绝原因来自 enforce（而非被前两段放行掩盖）
#[test]
fn pipeline_surfaces_enforce_deny_as_final_denial() {
    let (_a, fw) = fake(
        AuthDecision::Allow,
        AuthDecision::Allow,
        AuthDecision::Deny("运行时强制拒绝".into()),
    );
    let decision = fw.authorize(&req());
    assert!(
        matches!(&decision, AuthDecision::Deny(m) if m == "运行时强制拒绝"),
        "enforce 段拒绝必须成为最终决策: {decision:?}"
    );
}

/// 决策矩阵：弹窗后强制拒绝 —— 允许×弹窗×拒绝 → 拒绝
/// （RequireApproval 不中止管线，弹窗结果由 enforce 段最终裁决）
#[test]
fn pipeline_surfaces_enforce_deny_after_require_approval() {
    let (_a, fw) = fake(
        AuthDecision::Allow,
        AuthDecision::RequireApproval,
        AuthDecision::Deny("弹窗被拒".into()),
    );
    let decision = fw.authorize(&req());
    assert!(
        matches!(&decision, AuthDecision::Deny(m) if m == "弹窗被拒"),
        "弹窗后的强制拒绝必须成为最终决策: {decision:?}"
    );
}

#[test]
fn unregistered_resource_defaults_to_deny() {
    let fw = SecurityFramework::new();
    let r = AuthRequest {
        plugin_id: "p",
        resource: ResourceKind::Network,
        operation: "connect",
        target: "x",
    };
    assert!(matches!(fw.authorize(&r), AuthDecision::Deny(_)));
}

#[test]
fn decisions_are_counted_into_monitor() {
    let (_a, fw) = fake(
        AuthDecision::Allow,
        AuthDecision::Allow,
        AuthDecision::Deny("强制拒绝".into()),
    );
    let monitor = Arc::new(MetricsRegistry::new());
    fw.set_monitor(monitor.clone());
    fw.authorize(&req());
    fw.authorize(&req());
    let snap = monitor.snapshot();
    assert_eq!(
        snap["plugins"]["com.wasmnest.test"]["authz"]["deny"]
            .as_u64()
            .unwrap(),
        2
    );
}

// ==================== FsAuthorizer（fs 资源适配） ====================

/// fs 资源测试环境：真实 PermissionManager + FsAuthChecker（无头，弹窗层不可用）；
/// 返回 (permission, storage, authorizer, framework)——authorizer 供单阶段直调，
/// framework 已注册同一实例供管线端到端；storage 供预置持久授权记录
#[allow(clippy::type_complexity)]
/// 第一方清单里的插件 id（中性测试 id——测试表由 fs_environment 注入，
/// 判定机制与插件名无关，wasm-core 测试不持产品清单）
const FIRST_PARTY_PLUGIN: &str = "test.first-party";

fn fs_environment() -> (
    Arc<PermissionManager>,
    Arc<crate::storage::PluginStorage>,
    Arc<FsAuthorizer>,
    SecurityFramework,
) {
    let storage = crate::storage::PluginStorage::test_storage();
    let permission = Arc::new(PermissionManager::new());
    // 豁免表宿主注入——本测试环境注入测试表（.claude 项目段），
    // 使 first-party 断言成立；第三方插件不在表内 → 无豁免
    let fs_auth = Arc::new(FsAuthChecker::new(
        storage.clone(),
        None,
        vec![(
            FIRST_PARTY_PLUGIN,
            vec![crate::security::fs_auth::TrustedDir::ProjectSegment(
                ".claude",
            )],
        )],
    ));
    let authorizer = Arc::new(FsAuthorizer::new(permission.clone(), fs_auth));
    let fw = SecurityFramework::new();
    fw.register(authorizer.clone());
    (permission, storage, authorizer, fw)
}

fn fs_req<'a>(plugin_id: &'a str, operation: &'a str, target: &'a str) -> AuthRequest<'a> {
    AuthRequest {
        plugin_id,
        resource: ResourceKind::Fs,
        operation,
        target,
    }
}

/// 阶段 1 映射：read/write 分别查 fs:read / fs:write 声明；未知操作拒绝且指明操作名
#[test]
fn fs_declared_stage_maps_operation_to_permission() {
    let (permission, _storage, authorizer, _fw) = fs_environment();

    // 未声明权限：read → Deny 并指出 fs:read；write → Deny 并指出 fs:write
    let deny_read = authorizer.check_declared(&fs_req("com.test.p", "read", "/tmp/x"));
    assert!(
        matches!(&deny_read, AuthDecision::Deny(m) if m.contains(PERMISSION_FS_READ)),
        "deny reason must name the missing permission: {deny_read:?}"
    );
    let deny_write = authorizer.check_declared(&fs_req("com.test.p", "write", "/tmp/x"));
    assert!(
        matches!(&deny_write, AuthDecision::Deny(m) if m.contains(PERMISSION_FS_WRITE)),
        "{deny_write:?}"
    );

    // 只授 fs:read：read 放行、write 仍拒绝（权限粒度隔离，防越权升格）
    permission.grant_permissions("com.test.p", &[PERMISSION_FS_READ.to_string()]);
    assert_eq!(
        authorizer.check_declared(&fs_req("com.test.p", "read", "/tmp/x")),
        AuthDecision::Allow
    );
    assert!(matches!(
        authorizer.check_declared(&fs_req("com.test.p", "write", "/tmp/x")),
        AuthDecision::Deny(_)
    ));

    // 未知操作：拒绝且指明操作名（防未映射操作溜过声明段）
    let unknown = authorizer.check_declared(&fs_req("com.test.p", "exec", "/tmp/x"));
    assert!(
        matches!(&unknown, AuthDecision::Deny(m) if m.contains("exec")),
        "{unknown:?}"
    );
}

/// 端到端（改判结论）：**第一方**在具名集成目录段内经三层校验放行，
/// 第三方在同一目录段被拒——旧实现按 `.claude/` 子串对**任何**插件放行，
/// 那条判据已退役，这里锁的是改造后的两侧行为。
#[tokio::test]
async fn fs_first_party_integration_dir_allowed_third_party_denied() {
    let (permission, _storage, _authorizer, fw) = fs_environment();
    permission.grant_permissions(FIRST_PARTY_PLUGIN, &[PERMISSION_FS_READ.to_string()]);
    permission.grant_permissions("com.test.p", &[PERMISSION_FS_READ.to_string()]);

    let tmp = tempfile::TempDir::new().unwrap();
    let target = tmp
        .path()
        .join("proj")
        .join(".claude")
        .join("sub")
        .join("f.txt");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, "x").unwrap();

    assert_eq!(
        fw.authorize(&fs_req(
            FIRST_PARTY_PLUGIN,
            "read",
            target.to_str().unwrap()
        )),
        AuthDecision::Allow,
        "第一方在其具名集成目录段内须免弹窗放行"
    );
    assert!(
        matches!(
            fw.authorize(&fs_req("com.test.p", "read", target.to_str().unwrap())),
            AuthDecision::Deny(_)
        ),
        "第三方在同一 `.claude` 段必须被拒（无头无弹窗）——红测的管线侧"
    );
}

/// 端到端反例：无 fs:read 声明时，即便路径落在第一方集成目录段也拒绝
/// （声明段是管线第一道闸门，权限不足优先于目录预授权）
#[tokio::test]
async fn fs_undeclared_permission_denied_even_for_trusted_dir() {
    let (_permission, _storage, _authorizer, fw) = fs_environment();

    let tmp = tempfile::TempDir::new().unwrap();
    let target = tmp.path().join(".claude").join("f.txt");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, "x").unwrap();

    assert!(
        matches!(
            fw.authorize(&fs_req(
                FIRST_PARTY_PLUGIN,
                "read",
                target.to_str().unwrap()
            )),
            AuthDecision::Deny(_)
        ),
        "未声明 fs:read 时目录预授权也不得越过声明闸门"
    );
}

/// 端到端反例：有声明但路径非白名单且无持久授权、无头弹窗不可用 → 拒绝
/// （enforce 段最终仲裁，错误文案与手工链一致）
#[tokio::test]
async fn fs_headless_ungranted_path_denied_end_to_end() {
    let (permission, _storage, _authorizer, fw) = fs_environment();
    permission.grant_permissions("com.test.p", &[PERMISSION_FS_READ.to_string()]);

    let tmp = tempfile::TempDir::new().unwrap();
    let target = tmp.path().join("plain").join("f.txt");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, "x").unwrap();

    let decision = fw.authorize(&fs_req("com.test.p", "read", target.to_str().unwrap()));
    assert!(
        matches!(&decision, AuthDecision::Deny(m) if m.contains("fs 三层校验拒绝")),
        "headless ungranted fs access must be denied by enforce stage: {decision:?}"
    );
}

/// 端到端：持久化授权前缀命中（check_approved 段 Allow）→ 管线整体放行，
/// 且授权前缀之外的兄弟目录不被误放行（前缀边界语义）
#[tokio::test]
async fn fs_persisted_grant_prefix_allowed_end_to_end() {
    let (permission, storage, _authorizer, fw) = fs_environment();
    permission.grant_permissions("com.test.p", &[PERMISSION_FS_READ.to_string()]);

    let tmp = tempfile::TempDir::new().unwrap();
    let granted_root = tmp.path().join("shared");
    std::fs::create_dir_all(&granted_root).unwrap();
    storage
        .set(
            "com.test.p",
            "fs_granted_paths",
            serde_json::json!([granted_root.to_str().unwrap()]),
        )
        .await
        .expect("seed persisted grant");

    let inside = granted_root.join("data.jsonl");
    std::fs::write(&inside, "x").unwrap();
    assert_eq!(
        fw.authorize(&fs_req("com.test.p", "read", inside.to_str().unwrap())),
        AuthDecision::Allow,
        "persisted grant prefix must allow the path"
    );

    // 授权前缀的相邻目录（shared-other）不误匹配
    let sibling = tmp.path().join("shared-other").join("data.jsonl");
    std::fs::create_dir_all(sibling.parent().unwrap()).unwrap();
    std::fs::write(&sibling, "x").unwrap();
    assert!(
        matches!(
            fw.authorize(&fs_req("com.test.p", "read", sibling.to_str().unwrap())),
            AuthDecision::Deny(_)
        ),
        "sibling directory of a granted prefix must not be allowed"
    );
}

/// 端到端：`always_allow` 档放行未覆盖目标并落账，但**越不过声明闸门**
///
/// 两段断言在同一条管线上：① 未声明 `fs:read` 时即使档位是「始终允许」也 Deny
/// （manifest 声明门在阶段 1，策略层在阶段 2/3——硬闸门）；
/// ② 补上声明后同一路径放行，且读模型里出现一条 `always_allow` 记录。
/// 变异判据：把策略判定提到声明段之前（或让声明段放行）⇒ ① 转红。
#[tokio::test]
async fn always_allow_allows_undeclared_target_only_after_declaration() {
    use crate::security::auth_policy::{AuthPolicyStore, AuthResource, AuthStrategy};

    let (permission, storage, _authorizer, fw) = fs_environment();
    let tmp = tempfile::TempDir::new().unwrap();
    let target = tmp.path().join("new").join("f.txt");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, "x").unwrap();

    let store = AuthPolicyStore::with_ledger(storage.auth_ledger());
    store
        .set_strategy("com.test.p", AuthResource::Fs, AuthStrategy::AlwaysAllow)
        .await
        .expect("set strategy");

    let decision = fw.authorize(&fs_req("com.test.p", "read", target.to_str().unwrap()));
    assert!(
        matches!(&decision, AuthDecision::Deny(m) if m.contains(PERMISSION_FS_READ)),
        "始终允许档不得绕过 manifest 声明闸门: {decision:?}"
    );
    assert!(
        store
            .records_for_match("com.test.p", AuthResource::Fs)
            .await
            .unwrap()
            .is_empty(),
        "被声明门拒绝的调用不得留下自动放行记录"
    );

    permission.grant_permissions("com.test.p", &[PERMISSION_FS_READ.to_string()]);
    assert_eq!(
        fw.authorize(&fs_req("com.test.p", "read", target.to_str().unwrap())),
        AuthDecision::Allow,
        "声明补齐后未覆盖目标免询问放行"
    );
    let overview = store.overview("com.test.p", "T", Vec::new()).await.unwrap();
    assert_eq!(
        overview.records.len(),
        1,
        "免询问放行必须留痕: {overview:?}"
    );
    assert_eq!(overview.records[0].source, "always_allow");
    assert_eq!(overview.records[0].ops, vec!["read".to_string()]);
}

// ==================== 资源覆盖仲裁 ====================

/// 无请求（旧插件 / 未声明 resourceOverrides）：原样返回内核配置（零迁移）
#[test]
fn resolve_store_limits_without_request_returns_config() {
    let fw = SecurityFramework::new();
    let cfg = StoreLimits::default();
    let granted = fw.resolve_store_limits("com.wasmnest.legacy", &cfg, None);
    assert_eq!(granted, cfg, "无请求时必须与内核配置完全一致");
}

/// 仲裁：收紧请求保留（插件自我约束合法）；放宽请求钳回内核配置值
#[test]
fn resolve_store_limits_clamps_relaxed_request_and_keeps_tighter_one() {
    let fw = SecurityFramework::new();
    let cfg = StoreLimits::default();

    // 放宽：请求值超过内核配置 → 钳回配置值（插件不得突破运维设定）
    let relaxed = ResourceOverrides {
        max_memory_bytes: Some(cfg.max_memory_bytes * 2),
        fuel_per_call: Some(cfg.fuel_per_call * 2),
        ..ResourceOverrides::default()
    };
    let granted = fw.resolve_store_limits("com.wasmnest.heavy", &cfg, Some(&relaxed));
    assert_eq!(
        granted.max_memory_bytes, cfg.max_memory_bytes,
        "放宽请求须被钳回"
    );
    assert_eq!(granted.fuel_per_call, cfg.fuel_per_call);

    // 收紧：请求值低于内核配置 → 保留（自我约束）
    let tightened = ResourceOverrides {
        max_memory_bytes: Some(1024),
        ..ResourceOverrides::default()
    };
    let granted = fw.resolve_store_limits("com.wasmnest.tight", &cfg, Some(&tightened));
    assert_eq!(granted.max_memory_bytes, 1024, "收紧请求须保留");
    // 未请求字段继承配置
    assert_eq!(granted.max_tables, cfg.max_tables);
}

/// 运行时配置覆盖优先于插件请求：运维把上限降到 4MiB，插件请求 8MiB → 钳到 4MiB
/// （否则插件可借 manifest 绕过运维的运行时覆盖）
#[test]
fn resolve_store_limits_clamps_below_runtime_config_override() {
    let fw = SecurityFramework::new();
    let mut cfg = StoreLimits::default();
    cfg.max_memory_bytes = 4 * 1024 * 1024;

    let request = ResourceOverrides {
        max_memory_bytes: Some(8 * 1024 * 1024),
        ..ResourceOverrides::default()
    };
    let granted = fw.resolve_store_limits("com.wasmnest.heavy", &cfg, Some(&request));
    assert_eq!(
        granted.max_memory_bytes,
        4 * 1024 * 1024,
        "插件请求不得突破运维的运行时配置覆盖"
    );
}

/// api-call 资源：未声明不可调（互调门禁语义经框架保持）
#[test]
fn api_call_gate_via_framework() {
    let registry = Arc::new(ApiRegistry::new());
    registry
        .register(
            "com.wasmnest.target",
            &["com.wasmnest.target.run".to_string()],
        )
        .unwrap();
    let fw = SecurityFramework::new();
    fw.register(Arc::new(ApiCallAuthorizer::new(registry)));

    let allow = AuthRequest {
        plugin_id: "com.wasmnest.caller",
        resource: ResourceKind::ApiCall,
        operation: "invoke",
        target: "com.wasmnest.target.run",
    };
    assert_eq!(fw.authorize(&allow), AuthDecision::Allow);

    let deny = AuthRequest {
        target: "com.wasmnest.target.undeclared",
        ..allow
    };
    assert!(matches!(fw.authorize(&deny), AuthDecision::Deny(_)));
}
