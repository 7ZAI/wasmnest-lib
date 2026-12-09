//! 桌面 / 移动启动前必需端口装配的编译与缺席探针
//!
//! Phase 0 需要证明的不是「宿主已经改完」，而是**新端口形状能让两端在启动前
//! 完成显式装配**：路径、事件、授权弹窗、任务执行器与持久化端口都作为必填
//! 字段出现在组合根输入里，缺一项编译不过；运行期缺席（例如空路径）显性报错。
//!
//! 真实双端宿主接线仍由能力仓各纵向切片 + 平台协调票推进；本文件只固定
//! 「装配面必须长这样」的编译判据，避免后续切片把端口又做成全局单例或
//! 可选的 `Option` 静默降级。

use std::path::PathBuf;
use std::sync::Arc;

use super::auth::{AuthLedger, MemoryLedger};
use super::kv::{MemoryKvRepo, PluginKvRepository};

/// 应用路径端口（桌面 / 移动各自的 app_data / app_config / app_cache 派生）
trait AppPathPort: Send + Sync {
    fn app_data_dir(&self) -> PathBuf;
    fn app_config_dir(&self) -> PathBuf;
    fn app_cache_dir(&self) -> PathBuf;
}

/// 事件投递端口（无头宿主缺席时的语义由实现方决定；不得伪造授权放行）
trait EventSinkPort: Send + Sync {
    fn emit(&self, event: &str, payload: &str);
}

/// 授权弹窗端口（缺席 = 拒绝，不得默认放行）
trait PromptPort: Send + Sync {
    fn prompt(&self, request: &str) -> bool;
}

/// 任务执行器端口（http.fetch 等宿主执行器的装配面）
trait TaskExecutorPort: Send + Sync {
    fn dispatch(&self, kind: &str) -> Result<(), String>;
}

/// 启动前必需端口集合（全部非 `Option`：漏装配是编译错误，不是运行期静默）
pub(super) struct StartupPorts {
    kv: Arc<dyn PluginKvRepository>,
    ledger: Arc<dyn AuthLedger>,
    paths: Arc<dyn AppPathPort>,
    events: Arc<dyn EventSinkPort>,
    prompt: Arc<dyn PromptPort>,
    task: Arc<dyn TaskExecutorPort>,
}

impl StartupPorts {
    /// 运行期缺席校验（编译期必填之外的第二道闸）
    pub(super) fn validate(&self) -> Result<(), String> {
        if self.paths.app_data_dir().as_os_str().is_empty() {
            return Err("startup: app_data_dir is empty (path port not wired)".to_string());
        }
        if self.paths.app_config_dir().as_os_str().is_empty() {
            return Err("startup: app_config_dir is empty (path port not wired)".to_string());
        }
        if self.paths.app_cache_dir().as_os_str().is_empty() {
            return Err("startup: app_cache_dir is empty (path port not wired)".to_string());
        }
        Ok(())
    }

    /// 启动前收集/校验执行器自报（与生产组合根共用同一入口）
    pub(super) fn install_unit_executors(&self) -> Result<usize, String> {
        crate::host_api::unit_executor::register_collected_unit_executors_with(|_, _| {})
    }
}

/// 主形态宿主启动前装配（真实宿主在 `PluginHost::new` 之前调用同形入口）
fn assemble_profile_a(
    kv: Arc<dyn PluginKvRepository>,
    ledger: Arc<dyn AuthLedger>,
    paths: Arc<dyn AppPathPort>,
    events: Arc<dyn EventSinkPort>,
    prompt: Arc<dyn PromptPort>,
    task: Arc<dyn TaskExecutorPort>,
) -> StartupPorts {
    StartupPorts {
        kv,
        ledger,
        paths,
        events,
        prompt,
        task,
    }
}

/// 次形态宿主启动前装配（真实宿主在 `PluginManager` 初始化之前调用同形入口）
///
/// 与桌面同一组必填端口；端差异只在实现（SAF 路径 / 无头事件语义等），
/// 不在「哪些端口可以不装」。
fn assemble_profile_b(
    kv: Arc<dyn PluginKvRepository>,
    ledger: Arc<dyn AuthLedger>,
    paths: Arc<dyn AppPathPort>,
    events: Arc<dyn EventSinkPort>,
    prompt: Arc<dyn PromptPort>,
    task: Arc<dyn TaskExecutorPort>,
) -> StartupPorts {
    StartupPorts {
        kv,
        ledger,
        paths,
        events,
        prompt,
        task,
    }
}

// ==================== 测试替身 ====================

struct TestPaths(PathBuf, PathBuf, PathBuf);

impl AppPathPort for TestPaths {
    fn app_data_dir(&self) -> PathBuf {
        self.0.clone()
    }
    fn app_config_dir(&self) -> PathBuf {
        self.1.clone()
    }
    fn app_cache_dir(&self) -> PathBuf {
        self.2.clone()
    }
}

struct TestEvents;

impl EventSinkPort for TestEvents {
    fn emit(&self, _event: &str, _payload: &str) {}
}

struct TestPrompt;

impl PromptPort for TestPrompt {
    fn prompt(&self, _request: &str) -> bool {
        false
    }
}

struct TestTask;

impl TaskExecutorPort for TestTask {
    fn dispatch(&self, _kind: &str) -> Result<(), String> {
        Ok(())
    }
}

fn paths(root: &str) -> Arc<dyn AppPathPort> {
    let root = PathBuf::from(root);
    Arc::new(TestPaths(
        root.join("data"),
        root.join("config"),
        root.join("cache"),
    ))
}

#[test]
fn both_ends_can_assemble_required_ports_before_startup() {
    let profile_a = assemble_profile_a(
        Arc::new(MemoryKvRepo::new()),
        Arc::new(MemoryLedger::new()),
        paths("/tmp/probe-a"),
        Arc::new(TestEvents),
        Arc::new(TestPrompt),
        Arc::new(TestTask),
    );
    let profile_b = assemble_profile_b(
        Arc::new(MemoryKvRepo::new()),
        Arc::new(MemoryLedger::new()),
        paths("/tmp/probe-b"),
        Arc::new(TestEvents),
        Arc::new(TestPrompt),
        Arc::new(TestTask),
    );

    profile_a.validate().expect("profile A ports are complete");
    profile_b.validate().expect("profile B ports are complete");
    assert_ne!(
        profile_a.paths.app_data_dir(),
        profile_b.paths.app_data_dir(),
        "两端路径端口必须由各自宿主注入，不得共享进程级常量"
    );
    assert!(
        profile_a
            .install_unit_executors()
            .expect("profile A executor collection")
            > 0,
        "内核自报的 fs 执行器必须在启动前可见"
    );
    assert!(
        profile_b
            .install_unit_executors()
            .expect("profile B executor collection")
            > 0,
        "另一端同样经统一入口收集（端差异不得绕过校验）"
    );
}

#[test]
fn empty_path_port_is_fail_visible() {
    let ports = assemble_profile_a(
        Arc::new(MemoryKvRepo::new()),
        Arc::new(MemoryLedger::new()),
        Arc::new(TestPaths(
            PathBuf::new(),
            PathBuf::from("/tmp/config"),
            PathBuf::from("/tmp/cache"),
        )),
        Arc::new(TestEvents),
        Arc::new(TestPrompt),
        Arc::new(TestTask),
    );
    let err = ports.validate().expect_err("空 app_data_dir 必须显性报错");
    assert!(
        err.contains("app_data_dir"),
        "错误文本须点名缺席端口: {err}"
    );
}
