//! `UnitExecutor` 自报与多上下文端口隔离探针
//!
//! 证明两件后续迁移依赖的事：
//!
//! 1. 执行器实例**随宿主上下文**取域端口，不把某一实例的端口固定进全局字段；
//!    两份上下文各自装配不同端口时，执行结果互不串。
//! 2. 端口缺席 fail-visible（返回错误，不静默默认放行或返回空值）。
//!
//! 跨 crate 的「宿主实现 + inventory 自报 + 生产组合根收集」证据在夹具
//! `fixtures/unit-executor-probe{,-lib}`；本文件只证明同一二进制内多上下文的
//! 实例级隔离（这是进程级 `OnceLock` 无法表达的部分）。

use std::sync::Arc;

use wasmnest_host_kit::ports::{domain_ports, PortKey};

use crate::host_api::context::WasmHostContext;
use crate::host_api::unit_executor::UnitExecutor;

/// 探针端口：只投影一个标签，形状故意最小
trait TagPort: Send + Sync {
    fn tag(&self) -> &'static str;
}

/// 实例级端口 key（生产侧各能力域用自己的 `PortKey`，形状相同）
static TAG_KEY: PortKey<dyn TagPort> = PortKey::new("probe.tag");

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
        kind == "probe.tag"
    }

    fn execute(
        &self,
        host_ctx: &Arc<WasmHostContext>,
        _owner: &str,
        _kind: &str,
        _params: &serde_json::Value,
    ) -> Result<Option<String>, String> {
        let port = domain_ports(host_ctx.as_ref(), TAG_KEY)
            .ok_or_else(|| "probe tag port missing (fail-visible)".to_string())?;
        Ok(Some(port.tag().to_string()))
    }
}

/// 轻量无头上下文（不依赖 `test_support::common` 的 desktop-assembly 门控，
/// 保证四形态测试编译都能跑本探针）
fn headless_ctx() -> Arc<WasmHostContext> {
    let parts = crate::port_probe::headless_parts();
    let fs_auth = Arc::new(crate::security::fs_auth::FsAuthChecker::new(
        parts.storage.clone(),
        None,
        Vec::new(),
    ));
    let bus = Arc::new(crate::bus::MessageBus::new());
    Arc::new(WasmHostContext::new_headless(
        parts,
        fs_auth,
        bus,
        Arc::new(|_, _| {}),
    ))
}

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
        .execute(&ctx_a, "probe", "probe.tag", &serde_json::Value::Null)
        .expect("ctx-a port is installed");
    let out_b = executor
        .execute(&ctx_b, "probe", "probe.tag", &serde_json::Value::Null)
        .expect("ctx-b port is installed");

    assert_eq!(out_a.as_deref(), Some("ctx-a"));
    assert_eq!(out_b.as_deref(), Some("ctx-b"));
}

#[test]
fn missing_instance_port_is_fail_visible() {
    let ctx = headless_ctx();
    let err = TagExecutor
        .execute(&ctx, "probe", "probe.tag", &serde_json::Value::Null)
        .expect_err("未装配的实例级端口必须返回错误，不得静默回落");
    assert!(err.contains("missing"), "错误文本须点名端口缺席: {err}");
}
