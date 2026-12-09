//! host 测试共享脚手架（自 `manager/host.rs` 内联 `mod tests` 拆出）。
//!
//! 跨文件复用，故顶层项标 `pub(super)`（可见于 `host::tests` 及其后代）。

use super::*;
use std::sync::Mutex;
use wasmnest_host_sqlite::Database;

/// 本模块测试的不可测面说明：
///
/// - `PluginHost::new`：依赖 inventory 静态注册表与真实插件目录；app_handle 已
///   Option 化（None = 无头测试上下文），但集成测试在 crate 外无法访问私有字段,
///   仍需通过结构体字面量直接构造（tests 位于 host.rs 内部，可访问私有字段），
///   覆盖 new() 之后的全部宿主行为。
/// - `notify_startup` / `notify_shutdown` / `PluginServices::mark_plugin_error`：
///   无头测试上下文降级为纯日志跳过前端 emit（try_global None 分支），
///   静态插件回调链路由下方合成 inventory 条目测试覆盖。
/// - `dispatch_*_to_plugin` 的错误分支（WASM 实例缺失/调用失败）：仅有日志
///   副作用，无返回值可断言；成功路径由 `test_dispatch_lifecycle_and_input_to_wasm_plugin`
///   以「分发后 store 未被污染」间接验证。
/// - `invoke_wasm_command` 的非法 JSON 返回分支：需要构造返回坏 JSON 的恶意
///   WASM 插件，超出测试组件能力范围。

/// 构造无头测试宿主（app_handle = None）
///
/// 结构体字面量构造 PluginHost：字段私有但 tests 模块与 host.rs 同属一个
/// 模块树，可访问。所有子系统均用真实实现 + 内存 SQLite，仅 Tauri 相关
/// 能力降级（与 `test_support::setup_wasm_runtime` 测试同一策略）。
pub(super) async fn setup_host() -> PluginHost {
    // AppConfig 全局初始化（与 wasm_runtime 测试同策略；重复 init 幂等）
    static CONFIG_INIT: std::sync::Once = std::sync::Once::new();
    CONFIG_INIT.call_once(|| {
        let mut config = AppConfig::default();
        config.network.port = 8765;
        AppConfig::init(config);
    });

    let db = Arc::new(Mutex::new(
        Database::new(&PathBuf::from(":memory:")).unwrap(),
    ));
    db.lock().expect("db lock").init_schema().unwrap();
    let storage = Arc::new(PluginStorage::from_ports(
        Arc::new(wasmnest_host_sqlite::SqliteKvRepository::new(db.clone())),
        Arc::new(wasmnest_host_sqlite::SqliteAuthLedger::new(db.clone())),
    ));
    let plugin_db_root = std::env::temp_dir().join(format!(
        "wasmnest-hosttest-pluginroot-{}",
        std::process::id()
    ));
    let parts = crate::host_api::context::HostStorageParts {
        storage: storage.clone(),
        settings: Arc::new(wasmnest_host_sqlite::SqliteSettingsStore::new(db.clone())),
        secrets: Arc::new(wasmnest_host_sqlite::SqliteSecretsStore::new(db)),
        plugin_db_factory: Arc::new(wasmnest_host_sqlite::SqlitePluginDbFactory::new()),
        plugin_db_root: Some(plugin_db_root),
        events: None,
        prompts: None,
        paths: Arc::new(crate::host_api::ports::UnimplementedHostPaths),
    };
    let permission = Arc::new(PermissionManager::new());
    let registry = Arc::new(PluginRegistry::new());
    let message_bus = Arc::new(MessageBus::new());

    let wasm_runtime = Arc::new(
        WasmRuntime::new(
            storage.clone(),
            Arc::new(crate::host_api::ports::UnimplementedHostPaths),
            None,
            Vec::new(),
            crate::manager::runtime::AbiPolicy::UNCONSTRAINED,
        )
        .unwrap(),
    );

    let wasm_host_ctx = Arc::new(WasmHostContext::new(
        parts,
        permission.clone(),
        wasm_runtime.fs_auth().clone(),
        message_bus.clone(),
        Arc::new(crate::manager::capability::CapabilityRegistry::new()),
    ));

    wasm_host_ctx.security().set_monitor(wasm_runtime.monitor());
    // 与生产同形：授权记录容量丢弃计数也注入，无头用例可断言该计数
    wasm_runtime.fs_auth().set_monitor(wasm_runtime.monitor());
    // 网络侧同一机制：与生产同形注入，无头用例可断言网络记录的容量计数
    wasm_host_ctx.net_auth().set_monitor(wasm_runtime.monitor());
    // v24 认证记录下沉：认证中心（bedcode）配对/历史真源在插件私有库。
    // 无头测试无 AppHandle，注入进程级临时根使激活建表/播种/断言可达私有库
    // （auth-policy 闭环等依赖）
    // worker 调度器（与 `PluginHost::new` 的两阶段注入同构）：本 harness 直接拼
    // `PluginHost` 结构体字面量，必须做同一件事，否则 `host-worker` 入口报未装配
    wasm_host_ctx.set_worker_scheduler(wasm_runtime.workers().clone());

    // 能力域端口（lib-split 分批迁出）：迁出 `wasm_core` 的能力域
    // （mdns / ws / peer-net / http）经端口取宿主能力，生产在 `PluginHost::new` 的装配链里装；
    // 本 harness 直接拼 `PluginHost` 结构体字面量，**必须**做同一件事，否则停用
    // 路径上的属主回收（`activation.rs`）会因「端口未装配」而 panic（fail-visible
    // 的代价：无头用例里表现为测试红）。走与生产同一个入口，不在此处逐域 install——
    // 本文件曾逐域抄一份并漏掉 mdns，漏装只在「别的用例恰好先装过」时才看不出来。
    crate::host_api::install_capability_domain_ports(&wasm_host_ctx);

    PluginHost {
        plugins: Arc::new(RwLock::new(HashMap::new())),
        registry,
        permission,
        storage,
        wasm_runtime,
        wasm_plugins: Arc::new(RwLock::new(HashMap::new())),
        owner_sink: HostOwnerFailureSink::new(),
        owner_cleanup_skipped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        guest_lifecycle_skipped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        wasm_host_ctx,
        message_bus,
        plugin_timers: Arc::new(std::sync::Mutex::new(HashMap::new())),
        wasm_reload_throttle: Arc::new(std::sync::Mutex::new(HashMap::new())),
        runtime_error_notify_throttle: Arc::new(std::sync::Mutex::new(HashMap::new())),
        shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        user_plugins_dir: std::env::temp_dir().join("wasmnest-test-user-plugins"),
        frontend_channel: Arc::new(
            crate::security::frontend_channel::FrontendChannelRegistry::new(),
        ),
    }
}

// `setup_host_shared`（`Arc<PluginHost>` + 手工 `owner_sink.bind`）随夹具用例
// 迁宿主一并删除：宿主侧经 `PluginHost::new` 真实装配路径构造（该路径本身已按生产
// 顺序绑定属主失败端口），不再需要结构体字面量 scaffold。

/// 注册一条「用户 zip 安装」的插件记录，安装目录指向 `dir`
///
/// 落的是 `Loaded` 态、`rustLibrary` 为空（= 纯前端 zip 形态）；用例要 full 形态
/// （有 wasm 后端）就在此之后再写 `plugin.manifest.rust_library`。
/// 审批门禁只作用 `UserInstalled`，用例要走到激活/停用门必须先经此入口落一条
/// 免审批记录之外的插件记录（批准由 `PluginHost::approve_plugin` 显式调用）。
pub(super) async fn register_user_installed(
    host: &PluginHost,
    id: &str,
    dir: &std::path::Path,
    permissions: &[&str],
) {
    let mut plugin = make_plugin(id, PluginSource::UserInstalled, PluginState::Loaded);
    plugin.manifest.permissions = permissions.iter().map(|p| p.to_string()).collect();
    plugin.extension_path = dir.to_string_lossy().to_string();
    host.plugins.write().await.insert(id.to_string(), plugin);
}

/// 构造一个最小 LoadedPlugin（manifest 含 storage + terminal:input 权限）
pub(super) fn make_plugin(id: &str, source: PluginSource, state: PluginState) -> LoadedPlugin {
    LoadedPlugin {
        manifest: PluginManifest {
            id: id.to_string(),
            name: format!("Test {}", id),
            version: "1.0.0".to_string(),
            main: "index.ts".to_string(),
            permissions: vec!["storage".to_string(), "terminal:input".to_string()],
            plugin_type: PluginType::Frontend,
            // 余下字段取 Default，避免 SDK 追加可选字段时本夹具编译红
            ..Default::default()
        },
        state,
        extension_path: String::new(),
        activated_at: None,
        source,
    }
}

// 静态注册 Rust 插件夹具（合成 inventory 条目 / on_startup 标志 / SDK 型 manifest）
// 随该面整面退役一并删除（2026-12-04，issue #16）：内核不再有静态插件注册链路，
// 测试夹具只构造 WASM 应用插件记录（见上方 `make_plugin` / `register_user_installed`）。
