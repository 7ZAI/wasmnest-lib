use super::*;

/// 探针执行器：只为构造合成自报条目（不参与生产分发）
struct ProbeExecutorA;
struct ProbeExecutorB;

impl UnitExecutor for ProbeExecutorA {
    fn matches(&self, _kind: &str) -> bool {
        false
    }
    fn execute(
        &self,
        _host_ctx: &Arc<crate::host_api::context::WasmHostContext>,
        _owner: &str,
        _kind: &str,
        _params: &serde_json::Value,
    ) -> std::result::Result<Option<String>, String> {
        Err("probe executor A".to_string())
    }
}

impl UnitExecutor for ProbeExecutorB {
    fn matches(&self, _kind: &str) -> bool {
        false
    }
    fn execute(
        &self,
        _host_ctx: &Arc<crate::host_api::context::WasmHostContext>,
        _owner: &str,
        _kind: &str,
        _params: &serde_json::Value,
    ) -> std::result::Result<Option<String>, String> {
        Err("probe executor B".to_string())
    }
}

fn make_a() -> Arc<dyn UnitExecutor> {
    Arc::new(ProbeExecutorA)
}

fn make_b() -> Arc<dyn UnitExecutor> {
    Arc::new(ProbeExecutorB)
}

/// 内核内自报的执行器（只有 fs；http / process 已随域迁宿主）
/// 必须被收集到（本测试二进制不链宿主 lib，宿主执行器不在场属预期）
#[test]
fn in_crate_executors_are_self_reported_and_collected() {
    let names: Vec<&str> = collected_unit_executors().map(|e| e.name).collect();
    assert!(
        names.contains(&"fs."),
        "fs 执行器自报必须在场（漏报 = fs.* 单元运行期 unknown kind），实际: {names:?}"
    );
    assert!(
        names == vec!["fs."],
        "内核测试二进制只应收集到 fs 执行器；http / process 随域住宿主，实际: {names:?}"
    );
    // 工厂真的能造出对象（matches 契约抽查）
    for entry in collected_unit_executors() {
        let executor = (entry.make)();
        match entry.name {
            "fs." => assert!(executor.matches("fs.read")),
            other => panic!("未预期的内核执行器自报: {other}（登记进本用例后再放行）"),
        }
    }
}

/// 重复名自报必须显性报错（不同工厂类型也不能抢同一个 kind 命名空间）
#[test]
fn duplicate_self_report_names_are_rejected() {
    let a = UnitExecutorEntry {
        name: "probe.dup",
        make: make_a,
    };
    let b = UnitExecutorEntry {
        name: "probe.dup",
        make: make_b,
    };
    let err = validate_unit_executor_entries([&a, &b]).expect_err("同名自报必须判重");
    assert!(err.contains("probe.dup"), "错误文本须点名重复条目: {err}");

    // 唯一名通过（防空转：校验器不能恒 Err）
    let c = UnitExecutorEntry {
        name: "probe.other",
        make: make_a,
    };
    assert!(validate_unit_executor_entries([&a, &c]).is_ok());
    assert!(validate_unit_executor_entries(std::iter::empty()).is_ok());
}

/// 组合根收集入口：校验 + 逐条注册 + 计数，且不点名具体执行器
#[test]
fn collected_registration_helper_visits_every_entry() {
    let expected: Vec<&str> = collected_unit_executors().map(|e| e.name).collect();
    let mut seen: Vec<&'static str> = Vec::new();
    let count = register_collected_unit_executors_with(|name, _executor| seen.push(name))
        .expect("in-crate self-reports are unique");
    assert_eq!(count, expected.len());
    assert_eq!(seen, expected);
    assert_eq!(seen, vec!["fs."]);
}
