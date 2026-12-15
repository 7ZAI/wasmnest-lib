use super::*;
use crate::host_api::context::HostStorageParts;
use std::sync::Arc;
use wasmnest_host_api_core::plugin_db::UnavailablePluginDbFactory;
use wasmnest_host_api_core::settings::MemorySettingsStore;

/// 测试宿主上下文（内存 KV/账本 + 指定设置项；与 host_api 其余模块同构）
fn host_ctx_with(settings: Arc<MemorySettingsStore>) -> Arc<WasmHostContext> {
    let storage = crate::storage::PluginStorage::test_storage();
    let parts = HostStorageParts {
        storage: storage.clone(),
        settings,
        secrets: Arc::new(wasmnest_host_api_core::secrets::MemorySecretsStore::default()),
        plugin_db_factory: Arc::new(UnavailablePluginDbFactory),
        plugin_db_root: Some(std::env::temp_dir()),
        events: None,
        prompts: None,
        paths: Arc::new(crate::host_api::ports::UnimplementedHostPaths),
    };
    let permission = Arc::new(crate::permission::PermissionManager::new());
    let fs_auth = Arc::new(crate::security::fs_auth::FsAuthChecker::new(
        storage,
        None,
        Vec::new(),
    ));
    Arc::new(WasmHostContext::new(
        parts,
        permission,
        fs_auth,
        Arc::new(crate::bus::MessageBus::new()),
        crate::manager::capability::tests::test_registry(),
    ))
}

/// 测试宿主上下文（默认空设置表）
fn host_ctx() -> Arc<WasmHostContext> {
    host_ctx_with(Arc::new(MemorySettingsStore::default()))
}

/// 端事实桩：config 读取链路验证用（端口固定 8765，不依赖真实宿主服务器）
struct StubFacts;

impl HostFactsPort for StubFacts {
    fn platform_id(&self) -> String {
        "desktop".to_string()
    }

    fn inbound_server_port(&self) -> std::result::Result<String, String> {
        Ok("8765".to_string())
    }
}

/// 以 `test-plugin` 读配置（端事实取上下文当前注值；用例按需先 `set_host_facts`）
fn read(ctx: &WasmHostContext, key: &str) -> Result<Option<String>, String> {
    config_get(
        ctx.settings().as_ref(),
        ctx.ports().as_ref(),
        ctx.host_facts().as_ref(),
        "test-plugin",
        key,
    )
}

/// 白名单外 key：在触达任何全局单例前被拒绝（纯校验路径）
#[test]
fn config_get_key_not_in_whitelist_rejected() {
    let err = read(host_ctx().as_ref(), "network.password").unwrap_err();
    assert!(err.contains("not in whitelist"), "got: {}", err);
    assert!(err.contains("network.password"));
}

/// 空 key 同样拒绝
#[test]
fn config_get_empty_key_rejected() {
    let err = read(host_ctx().as_ref(), "").unwrap_err();
    assert!(err.contains("not in whitelist"), "got: {}", err);
}

/// system.time_ms：返回接近当前的 Unix 毫秒（纯 std 时间，无全局状态）
///
/// 该 key 是 wasm 插件唯一的时钟来源（wasm32 无 SystemTime），值必须可解析
#[test]
fn config_get_current_time_ms_ok() {
    let before_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let value = read(host_ctx().as_ref(), "system.time_ms")
        .expect("time key ok")
        .expect("some value");
    let parsed: u128 = value.parse().expect("parse ms");
    assert!(
        parsed >= before_ms,
        "got {} before now {}",
        parsed,
        before_ms
    );
}

/// home_dir：返回非空主目录路径
#[test]
fn config_get_home_dir_ok() {
    let value = read(host_ctx().as_ref(), "home_dir")
        .expect("home dir ok")
        .expect("some value");
    assert!(!value.is_empty());
}

/// os.platform：返回宿主平台名（std::env::consts::OS，无全局状态）
///
/// 插件侧 wasm32-unknown-unknown 无法感知宿主 OS，命令包装等
/// 平台相关逻辑依赖此值（scheduler 插件 inline 命令 sh -c vs cmd /C）
#[test]
fn config_get_os_platform_ok() {
    let value = read(host_ctx().as_ref(), "os.platform")
        .expect("platform key ok")
        .expect("some value");
    // 必须与 std 编译目标一致（当前进程的平台），插件据此分支
    assert_eq!(value, std::env::consts::OS);
    assert!(!value.is_empty());
}

/// network.port：读宿主注入的入站服务器运行态端口（[`HostFactsPort`] 投影）
///
/// ① 注入端事实（桩端口 8765）→ 原值返回；② 未注入（缺省
/// `UnimplementedHostFacts`）→ 显性报错且点名 plugin，不回退配置默认端口。
/// 端读取实现本体（桌面 ServerSupervisor）在宿主，见
/// `桌面宿主 src-tauri/src/plugin/host_facts.rs`。
#[test]
fn config_get_network_port_ok_and_fail_visible() {
    let ctx = host_ctx();
    ctx.set_host_facts(Arc::new(StubFacts));
    let value = read(ctx.as_ref(), "network.port")
        .expect("port key ok")
        .expect("some value");
    assert_eq!(value, "8765");

    // 未注入端事实：fail-visible（不回落默认端口；错误点名 plugin 便于定位）
    let bare = host_ctx();
    let err = read(bare.as_ref(), "network.port").unwrap_err();
    assert!(err.contains("no inbound server"), "got: {err}");
    assert!(
        err.contains("test-plugin"),
        "错误必须点名 plugin，got: {err}"
    );
}

/// 认证域两项有效期的读侧契约——
/// ① 键缺失 → 与宿主命令面同默认值；② 落库后读回新值（写侧走 host-auth
/// `auth-setting-set`，两处共用 `settings` 表同一键）；③ 非法值回默认不报错
#[test]
fn config_get_auth_ttls_default_persisted_and_fallback() {
    let settings = Arc::new(MemorySettingsStore::default());
    let ctx = host_ctx_with(settings.clone());

    // ① 缺省（表内无键）
    assert_eq!(
        read(ctx.as_ref(), "pairing_code_ttl").expect("read"),
        Some("60".to_string())
    );
    assert_eq!(
        read(ctx.as_ref(), "qr_token_ttl").expect("read"),
        Some("300".to_string())
    );

    // ② 落库（模拟 host-auth auth-setting-set 的写入结果）后读回新值
    settings.set("pairing_code_ttl", "600");
    settings.set("qr_token_ttl", "1200");
    assert_eq!(
        read(ctx.as_ref(), "pairing_code_ttl").expect("read"),
        Some("600".to_string())
    );
    assert_eq!(
        read(ctx.as_ref(), "qr_token_ttl").expect("read"),
        Some("1200".to_string())
    );

    // ③ 非法值（非十进制）→ 回默认值，不报错（宿主命令面同口径）
    settings.set("qr_token_ttl", "abc");
    assert_eq!(
        read(ctx.as_ref(), "qr_token_ttl").expect("read"),
        Some("300".to_string())
    );
}
