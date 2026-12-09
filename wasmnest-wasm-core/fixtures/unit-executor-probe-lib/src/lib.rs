//! T02 执行器自报夹具库
//!
//! 本 crate **除了自报一个执行器之外什么都不做**。它被 `linked` 二进制强制引用时，
//! `inventory` 的链接段静态会执行，`probe.echo` 出现在收集结果里；`unlinked`
//! 二进制不提及本 crate 时，rlib 不进最终链接，收集结果里没有它。
//!
//! 这回答的是「宿主实现 `UnitExecutor` + 跨 crate 自报」的链接期事实，而不是
//! 在同一个 crate 里用单元测试假装跨 crate。

use std::sync::Arc;

use wasmnest_wasm_core::host_api::context::WasmHostContext;
use wasmnest_wasm_core::host_api::unit_executor::UnitExecutor;

/// 自报名（装配日志与 unique 校验的锚点）
pub const PROBE_NAME: &str = "probe.echo";

/// 最小宿主执行器：只证明 `matches` / `execute` 形状可在宿主 crate 实现
pub struct ProbeExecutor;

impl UnitExecutor for ProbeExecutor {
    fn matches(&self, kind: &str) -> bool {
        kind == PROBE_NAME
    }

    fn execute(
        &self,
        _host_ctx: &Arc<WasmHostContext>,
        _owner: &str,
        _kind: &str,
        _params: &serde_json::Value,
    ) -> Result<Option<String>, String> {
        Ok(Some("probe.echo:ok".to_string()))
    }
}

wasmnest_wasm_core::submit_unit_executor!(PROBE_NAME, || Arc::new(ProbeExecutor));
