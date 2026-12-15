use std::sync::Arc;

use crate::host_api::context::WasmHostContext;

/// 默认「无传输端点」：不伪造空壳广播；用例可注入自己的判定
struct NoEndpoints;

impl crate::host_api::ports::TransportEndpointUsage for NoEndpoints {
    fn has_endpoints(&self, _plugin_id: &str) -> bool {
        false
    }
}

pub(crate) fn install(host_ctx: &Arc<WasmHostContext>) {
    host_ctx.set_transport_endpoint_usage(Arc::new(NoEndpoints));
}
