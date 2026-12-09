//! 重复自报：两个不同实现抢同一个 `name` ⇒ 校验与注册入口都必须显性报错

use std::sync::Arc;

use wasmnest_wasm_core::host_api::context::WasmHostContext;
use wasmnest_wasm_core::host_api::unit_executor::{
    register_collected_unit_executors_with, validate_collected_unit_executors, UnitExecutor,
};

struct ProbeA;
struct ProbeB;

impl UnitExecutor for ProbeA {
    fn matches(&self, _kind: &str) -> bool {
        false
    }
    fn execute(
        &self,
        _host_ctx: &Arc<WasmHostContext>,
        _owner: &str,
        _kind: &str,
        _params: &serde_json::Value,
    ) -> Result<Option<String>, String> {
        Err("probe A".to_string())
    }
}

impl UnitExecutor for ProbeB {
    fn matches(&self, _kind: &str) -> bool {
        false
    }
    fn execute(
        &self,
        _host_ctx: &Arc<WasmHostContext>,
        _owner: &str,
        _kind: &str,
        _params: &serde_json::Value,
    ) -> Result<Option<String>, String> {
        Err("probe B".to_string())
    }
}

fn make_a() -> Arc<dyn UnitExecutor> {
    Arc::new(ProbeA)
}

fn make_b() -> Arc<dyn UnitExecutor> {
    Arc::new(ProbeB)
}

wasmnest_wasm_core::submit_unit_executor!("probe.dup", make_a);
wasmnest_wasm_core::submit_unit_executor!("probe.dup", make_b);

fn main() {
    let err = validate_collected_unit_executors().expect_err("同名自报必须判重");
    assert!(err.contains("probe.dup"), "错误文本须点名重复条目: {err}");

    let mut called = false;
    let err = register_collected_unit_executors_with(|_, _| called = true)
        .expect_err("重复自报时注册入口必须拒绝");
    assert!(err.contains("probe.dup"), "错误文本须点名重复条目: {err}");
    assert!(!called, "校验失败后不得调用任何注册回调");
    println!("duplicate: rejected before registration as expected");
}
