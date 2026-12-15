use super::*;

/// `world core` 的每个 import 都必须被 [`add_to_linker`] 注册（worker 契约面
/// 审核收口）
///
/// 为什么需要这条：`component::tests::linker` 的两条用例只断言「注册过程不报错」，
/// 漏注册一个 interface 时它们全绿——而 `world core` 的 import 是**每个插件都
/// 导入**的，漏一个就是「编译面全绿、全部插件实例化报缺 import」的静默断链。
/// 这里用「同一接口重复注册必报 defined twice」反证宿主接口确实已进 linker：
/// 把清单里的 `host_worker` 摘掉，本用例即转红。
#[test]
fn host_worker_is_registered_by_add_to_linker() {
    use wasmtime::component::HasSelf;
    use wasmtime::Engine;

    let core_config = crate::config::CoreConfig::default();
    let config = crate::runtime::engine::build_engine_config(
        &core_config,
        crate::config::plugin_debug_mode(),
    );
    let engine = Engine::new(&config).expect("create test engine");
    let mut linker = Linker::new(&engine);

    add_to_linker(&mut linker).expect("register core interfaces");

    let err = wasmnest::plugin::host_worker::add_to_linker::<
        WasmPluginState,
        HasSelf<WasmPluginState>,
    >(&mut linker, |s| s)
    .expect_err("host-worker 已被 add_to_linker 注册，重复注册必须报 defined twice");
    assert!(
        err.to_string().contains("defined twice"),
        "重复注册 host-worker 必须报 defined twice，got: {err}"
    );
}
