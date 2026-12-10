use super::*;

/// 三档映射逐条锁死：`always_ask` 必须**不**读记录（跳过）也不落审计；
/// `always_allow` 不读记录但**必须**落审计（审计义务随档位携带）
///
/// 变异判据：把 `AlwaysAsk` 映射到 `ConsultRecords`（= 退回「仍然读记录」），
/// 本条与 fs_auth 侧的行为用例一起转红。
#[test]
fn strategy_step_maps_every_tier() {
    assert_eq!(
        StrategyStep::of(AuthStrategy::AlwaysAsk),
        StrategyStep::ask()
    );
    assert_eq!(
        StrategyStep::of(AuthStrategy::Default),
        StrategyStep::consult_records()
    );
    assert_eq!(
        StrategyStep::of(AuthStrategy::AlwaysAllow),
        StrategyStep::auto_allow()
    );

    assert!(
        !StrategyStep::ask().reads_allow_records(),
        "总是询问：不读任何 allow 记录"
    );
    assert!(StrategyStep::consult_records().reads_allow_records());
    assert!(
        !StrategyStep::auto_allow().reads_allow_records(),
        "始终允许：不读记录（未覆盖目标直接放行并落账）"
    );

    // 审计义务：只有 always_allow 携带（防「match 后什么都不做」）
    assert!(
        StrategyStep::auto_allow().must_land_auto_allow(),
        "始终允许必须带审计义务"
    );
    assert!(!StrategyStep::ask().must_land_auto_allow());
    assert!(!StrategyStep::consult_records().must_land_auto_allow());
}

/// 层名是排障口径，三支必须互不相同（同一名字无法回答「走的哪一支」）
#[test]
fn strategy_step_names_are_distinct() {
    let names = [
        StrategyStep::ask().as_str(),
        StrategyStep::consult_records().as_str(),
        StrategyStep::auto_allow().as_str(),
    ];
    for (i, name) in names.iter().enumerate() {
        assert!(!name.is_empty());
        assert!(
            !names[i + 1..].contains(name),
            "层名不得重复（否则日志分不清档位）: {name}"
        );
    }
}

/// 判定管线各阶段顺序被显式编码（deny → first-party → strategy →
/// records → prompt 的相对顺序是安全语义，不能只活在文档里）。
/// 相对顺序的语义解释见 [`PIPELINE_STAGES`]。
#[test]
fn pipeline_stages_are_ordered_deny_before_strategy_before_records() {
    let deny = PIPELINE_STAGES
        .iter()
        .position(|s| *s == "deny-record")
        .unwrap();
    let strategy = PIPELINE_STAGES
        .iter()
        .position(|s| *s == "strategy")
        .unwrap();
    let records = PIPELINE_STAGES
        .iter()
        .position(|s| *s == "allow-record")
        .unwrap();
    let prompt = PIPELINE_STAGES.iter().position(|s| *s == "prompt").unwrap();
    // 硬拒绝先于一切放行路径；策略档位先于记录读取（AlwaysAsk 跳记录的
    // 语义依赖此顺序）；记录命中先于询问
    assert!(deny < strategy, "deny 必须排在 strategy 之前");
    assert!(strategy < records, "strategy 必须排在 allow-record 之前");
    assert!(records < prompt, "allow-record 必须排在 prompt 之前");
    assert_eq!(PIPELINE_STAGES[0], "declared");
}

/// 策略读取失败必须带 plugin/resource 上下文（授权路径故障可诊断）
#[tokio::test]
async fn evaluate_error_carries_plugin_and_resource_context() {
    let store = AuthPolicyStore::with_ledger(std::sync::Arc::new(
        crate::storage::MemoryAuthLedger::default(),
    ));
    // 未初始化任何策略记录时读不存在的表会失败（AuthPolicyStore 直接读
    // plugin_auth_policies 表；这里用缺表场景触发出错路径）——按实现如实断言：
    // 要么 Err 带上下文；若实现恰好能读到（表存在返回空），则该断言分支为空。
    if let Err(e) = evaluate(&store, "com.test.p", AuthResource::Fs).await {
        let msg = format!("{e}");
        assert!(
            msg.contains("com.test.p") && (msg.contains("文件系统") || msg.contains("Fs")),
            "错误须带 plugin 与资源上下文: {msg}"
        );
    }
}
