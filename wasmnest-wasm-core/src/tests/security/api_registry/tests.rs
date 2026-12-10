use super::*;

/// 登记后可命中；未登记的 api 不命中（门禁核心判定）
#[test]
fn contains_after_register() {
    let reg = ApiRegistry::new();
    assert!(!reg.contains("com.wasmnest.scheduler.add"));
    reg.register(
        "com.wasmnest.scheduler",
        &["com.wasmnest.scheduler.add".to_string()],
    )
    .unwrap();
    assert!(reg.contains("com.wasmnest.scheduler.add"));
    assert!(!reg.contains("com.wasmnest.scheduler.none"));
}

/// 停用注销后目标不可调（「未激活插件目标调用被拒」验收）
#[test]
fn unregister_removes_plugin_apis() {
    let reg = ApiRegistry::new();
    reg.register(
        "com.wasmnest.scheduler",
        &[
            "com.wasmnest.scheduler.add".to_string(),
            "com.wasmnest.scheduler.list".to_string(),
        ],
    )
    .unwrap();
    reg.register(
        "com.wasmnest.other",
        &["com.wasmnest.other.ping".to_string()],
    )
    .unwrap();
    reg.unregister("com.wasmnest.scheduler");
    assert!(!reg.contains("com.wasmnest.scheduler.add"));
    // 其他插件的 api 不受影响
    assert!(reg.contains("com.wasmnest.other.ping"));
    assert_eq!(reg.len(), 1);
}

/// 重复登记幂等；**他插件抢占同名 api 被拒（fail-closed）**
///
/// 变异判据：把 register 改回「后登记覆盖」⇒ 本测试转红（劫持者
/// 回复会被回复道校验当原属主接受，正是要挡的形态）。
#[test]
fn register_idempotent_and_rejects_cross_plugin_conflict() {
    let reg = ApiRegistry::new();
    reg.register("p1", &["a.x".to_string()]).unwrap();
    reg.register("p1", &["a.x".to_string()]).unwrap();
    assert_eq!(reg.len(), 1);

    // 另一插件声明同名 api：必须拒绝，且错误点名两侧，原登记不受影响
    let err = reg
        .register("p2", &["a.x".to_string()])
        .expect_err("跨插件冲突必须被拒");
    assert!(
        format!("{err}").contains("a.x") && format!("{err}").contains("p1"),
        "错误须点名冲突 api 与原属主: {err}"
    );
    assert!(reg.contains("a.x"));
    assert_eq!(
        reg.owner_of("a.x").as_deref(),
        Some("p1"),
        "原属主登记不得被覆盖"
    );

    reg.unregister("p1");
    assert!(!reg.contains("a.x"));
    // p1 注销后 p2 才可声明（无冲突 → 正常登记）
    reg.register("p2", &["a.x".to_string()]).unwrap();
    assert_eq!(reg.owner_of("a.x").as_deref(), Some("p2"));
}

/// 门禁 + 属主解析单锁合一：`gate` 与 `owner_of` 同表同语义，
/// 未命中返回 None（门禁拒绝与属主取不到不会漂移）
#[test]
fn gate_combines_existence_and_owner_in_one_read() {
    let reg = ApiRegistry::new();
    assert_eq!(reg.gate("a.x"), None, "未登记：门禁拒绝且无属主");
    reg.register("p1", &["a.x".to_string()]).unwrap();
    assert_eq!(reg.gate("a.x").as_deref(), Some("p1"));
    reg.unregister("p1");
    assert_eq!(reg.gate("a.x"), None, "注销后两者同时失效");
    // 与 owner_of / contains 完全同源
    assert_eq!(reg.gate("a.x"), reg.owner_of("a.x"));
    assert_eq!(reg.gate("a.x").is_some(), reg.contains("a.x"));
}

/// 空清单登记 / 未登记插件注销：幂等无操作
#[test]
fn empty_register_and_unknown_unregister_noop() {
    let reg = ApiRegistry::new();
    reg.register("p1", &[]).unwrap();
    reg.unregister("ghost");
    assert_eq!(reg.len(), 0);
}

/// `owner_of` 与 `contains` 同表同语义：命中返回声明方，未命中返回 None
/// （回复道 sender 校验依据——门禁放行与属主解析不得漂移）
#[test]
fn owner_of_matches_contains_semantics() {
    let reg = ApiRegistry::new();
    reg.register(
        "com.wasmnest.bedcode",
        &["com.wasmnest.bedcode.pair".to_string()],
    )
    .unwrap();
    assert_eq!(
        reg.owner_of("com.wasmnest.bedcode.pair").as_deref(),
        Some("com.wasmnest.bedcode")
    );
    assert_eq!(reg.owner_of("com.wasmnest.bedcode.nope"), None);
    // 注销后两者同时失效
    reg.unregister("com.wasmnest.bedcode");
    assert_eq!(reg.owner_of("com.wasmnest.bedcode.pair"), None);
    assert!(!reg.contains("com.wasmnest.bedcode.pair"));
}

/// 同名 api 被**拒绝**抢占：属主解析保持首个声明方（fail-closed）
#[test]
fn owner_of_keeps_first_declarer_when_conflict_rejected() {
    let reg = ApiRegistry::new();
    reg.register("p1", &["shared.api".to_string()]).unwrap();
    assert!(
        reg.register("p2", &["shared.api".to_string()]).is_err(),
        "冲突登记必须失败"
    );
    assert_eq!(
        reg.owner_of("shared.api").as_deref(),
        Some("p1"),
        "属主必须是首个声明方"
    );
}
