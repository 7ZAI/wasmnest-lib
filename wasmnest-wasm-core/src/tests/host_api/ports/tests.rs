//! 单元测试面（从 `ports.rs` 内联 `mod tests` 抽出）
//!
//! 模块路径与内联形态等价（`host_api::ports::tests`），私有项可见性不变。

use super::*;

use std::sync::Arc;

use wasmnest_host_kit::ports::{domain_ports, PortKey};

use crate::host_api::context::WasmHostContext;
use crate::host_api::unit_executor::UnitExecutor;

/// 无头端口占位面 fail-visible：无 app 参数的方法逐一断言（显性错误 / 空值）。
///
/// 平台句柄参数已全部移除：宿主实现在装配期捕获本端句柄，
/// 在进端口前已被 `require_app` 拦截（"headless context"），占位实现运行时
/// 不可达；真 app 路径由宿主集成测试覆盖。新增「无 app 参数」端口方法必须
/// 在此同步补断言（防「占位实现静默成功」漂移）。
#[tokio::test]
async fn unimplemented_ports_fail_visibly() {
    let ports = UnimplementedPorts;
    assert!(ports.auth_engine().is_none());
    assert!(ports.global_token().is_empty());
    let (min_ms, max_ms) = ports.reconnect_bounds();
    assert!(min_ms > 0 && max_ms >= min_ms);
    assert!(ports.platform_pick_shared_directory().await.is_err());
    assert!(ports.notify_show("t", "a", "b", true, true).await.is_err());
    assert!(ports.notify_check_permission().await.is_err());
    assert!(ports.notify_request_permission().await.is_err());
    assert!(ports.notify_vibrate(100).await.is_err());
    assert!(ports.notify_play_sound().await.is_err());
}

// ==================== 实例级域端口隔离 ====================

/// 测试端口：只投影一个标签，形状故意最小（生产侧各能力域用自己的端口 trait）
trait TagPort: Send + Sync {
    fn tag(&self) -> &'static str;
}

/// 实例级端口 key（生产侧各能力域用自己的 `PortKey`，形状相同）
static TAG_KEY: PortKey<dyn TagPort> = PortKey::new("test.tag");

struct Tag(&'static str);

impl TagPort for Tag {
    fn tag(&self) -> &'static str {
        self.0
    }
}

/// 从**本次调用**的宿主上下文取端口；不缓存、不读全局
struct TagExecutor;

impl UnitExecutor for TagExecutor {
    fn matches(&self, kind: &str) -> bool {
        kind == "test.tag"
    }

    fn execute(
        &self,
        host_ctx: &Arc<WasmHostContext>,
        _owner: &str,
        _kind: &str,
        _params: &serde_json::Value,
    ) -> std::result::Result<Option<String>, String> {
        let port = domain_ports(host_ctx.as_ref(), TAG_KEY)
            .ok_or_else(|| "tag port missing (fail-visible)".to_string())?;
        Ok(Some(port.tag().to_string()))
    }
}

/// 轻量无头上下文（内存仓储 + fail-visible 私有库工厂；不建 WasmRuntime）
fn headless_ctx() -> Arc<WasmHostContext> {
    let parts = crate::host_api::tests::memory_parts();
    let fs_auth = Arc::new(crate::security::fs_auth::FsAuthChecker::new(
        parts.storage.clone(),
        None,
        Vec::new(),
    ));
    Arc::new(WasmHostContext::new_headless(
        parts,
        fs_auth,
        Arc::new(crate::bus::MessageBus::new()),
        Arc::new(|_, _| {}),
    ))
}

/// 两份宿主上下文各自装配的域端口互不串
///
/// 进程级 `OnceLock` 表达不了这一层：执行器按**本次调用**的上下文取端口，
/// 若实现把某一实例的端口固定进全局字段，这里会读到对方的标签。
#[test]
fn two_contexts_keep_their_own_domain_ports() {
    let ctx_a = headless_ctx();
    let ctx_b = headless_ctx();

    let port_a: Arc<dyn TagPort> = Arc::new(Tag("ctx-a"));
    let port_b: Arc<dyn TagPort> = Arc::new(Tag("ctx-b"));
    ctx_a.set_domain_ports(TAG_KEY, port_a);
    ctx_b.set_domain_ports(TAG_KEY, port_b);

    let executor = TagExecutor;
    let out_a = executor
        .execute(&ctx_a, "owner", "test.tag", &serde_json::Value::Null)
        .expect("ctx-a port is installed");
    let out_b = executor
        .execute(&ctx_b, "owner", "test.tag", &serde_json::Value::Null)
        .expect("ctx-b port is installed");

    assert_eq!(out_a.as_deref(), Some("ctx-a"));
    assert_eq!(out_b.as_deref(), Some("ctx-b"));
}

/// 未装配的实例级端口必须显性报错，不得静默回落
#[test]
fn missing_instance_port_is_fail_visible() {
    let ctx = headless_ctx();
    let err = TagExecutor
        .execute(&ctx, "owner", "test.tag", &serde_json::Value::Null)
        .expect_err("未装配的实例级端口必须返回错误，不得静默回落");
    assert!(err.contains("missing"), "错误文本须点名端口缺席: {err}");
}
