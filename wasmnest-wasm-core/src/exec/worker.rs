//! worker 调度器：插件内嵌 worker 的受理、执行与终态投递（双端机制层）
//!
//! worker 是声明插件私属的即用即弃纯计算 wasm 子资源。主插件经宿主
//! `host-worker.submit(worker, input)` 提交一个 job；宿主在**专用线程**上完成
//! 「编译 → 新建 Store → 实例化 → `worker.run(input)` → 丢弃 Store」，终态经可选导出
//! `events-worker#on-worker-event` 回到主插件。这期间主插件实例照常服务其它调用
//! ——这是 worker 与进程内计算的全部区别：重计算不再占住主插件的单实例串行面。
//!
//! ## 执行模型
//!
//! - **一 job 一线程一 Store**：每次运行都是全新 Store，用完即弃（线性内存随之
//!   释放）。worker 之间零共享状态，协作只能回到主插件编排。
//! - **worker linker 只注册 WASI，且只装 WASI 0.3**：与主插件 linker 分开装配。
//!   worker 契约目标是 wasip3（产物按 `wasm32-wasip3` 构建，`wit/worker.wit`），
//!   p2 面不为 worker 装配——按 wasip2 构建的产物在实例化期即失败，失败文案点名
//!   「按 wasip3 重建」。携带宿主 import 的产物同样在实例化期因缺实现失败
//!   （job `failed`）——宿主函数只在主插件自己的调用线程上有并发安全保证，从 job
//!   线程触达它们不在设计之内。
//! - **取消 = 标记**：排队中的 job 不再启动；已在跑的靠燃料自然终结，结果丢弃。
//!   不做抢占。
//!
//! ## 受理与背压
//!
//! - [`WorkerScheduler::submit`] 同步拒绝三类请求：worker 名未声明 / 输入超限 /
//!   在途 job 数达队列上限；其余一律受理并立即返回 job id。
//! - 并发上限在调度侧兑现：全局同时运行数与单插件同时运行数各有上限，超出的 job
//!   排队，腾出并发位即补位。
//! - 终态投递**阻塞到主插件消费**：投递出口是宿主注入的
//!   `PluginServices::dispatch_worker_event`，主插件侧队列满则投递线程等待。投递
//!   由调度器唯一的专用线程串行执行，等待不发生在 guest 调用线程上，因此不会与
//!   调用方实例自等待；待投递 job 数计入在途上限，队列不会无界增长。终态事件直载
//!   输出、没有可回查的快照，丢弃即结果永久丢失。
//!
//! ## 声明的生命周期
//!
//! worker 声明（manifest `workers` 块 + 插件包目录）由宿主在插件激活时
//! [`declare`](WorkerScheduler::declare)、停用时 [`forget`](WorkerScheduler::forget)。
//! 两个动作都会把该插件此前提交的在途 job 标记为「取消且不再投递」：实例被替换或
//! 拆除后，旧 job 的终态没有消费方。
//!
//! ## job 线程的运行时上下文
//!
//! job 线程是**不带 tokio 句柄的普通线程**。提交点在主插件的 guest 调用栈内，而
//! 生产默认调用模型下那条调用线程本身就没有 runtime 上下文可捕获，所以这里不
//! 依赖提交点：异步入口一律经 [`crate::runtime_util::block_on_async`] 的 ambient
//! 兜底驱动，与主插件 `mutex` 调用模型的调用线程是同一条路径。

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use wasmnest_host_kit::limits::StoreLimits;
use wasmnest_host_kit::metrics::{PluginMetrics, TrapKind};
use wasmnest_host_kit::ports::HostPorts;
use wasmnest_host_kit::state::WasiSlot;
use wasmtime::component::{Component, Linker};
use wasmtime::{Engine, ResourceLimiter};

use crate::config::CoreConfig;
use crate::host_api::context::WasmHostContext;
use crate::manifest::WorkerDecl;
use crate::runtime::engine::{self, InstantiateMode, StoreProfile};
use crate::runtime::wasi;
use crate::runtime_util::block_on_async;
use wasmnest_base::constants::{
    PLUGIN_WORKER_INPUT_MAX_BYTES, PLUGIN_WORKER_MAX_CONCURRENT_GLOBAL,
    PLUGIN_WORKER_MAX_CONCURRENT_PER_PLUGIN, PLUGIN_WORKER_OUTPUT_MAX_BYTES,
    PLUGIN_WORKER_QUEUE_DEPTH,
};

// ==================== 终态词汇 ====================

/// 终态 `state`：`run` 正常返回，`output` 直载返回值
const STATE_SUCCEEDED: &str = "succeeded";
/// 终态 `state`：运行期失败（产物不可实例化 / trap / 燃料耗尽 / 输出超限）
const STATE_FAILED: &str = "failed";
/// 终态 `state`：提交方取消，输出丢弃
const STATE_CANCELED: &str = "canceled";

/// worker 组件唯一导出的项名（`wasmnest:plugin/worker.run@<版本>`）
///
/// 组件版本与契约不等时该项取不到，job 以 `failed` 收场（版本进了导出名，
/// 错配不可能被静默放过）。
fn run_export_name() -> &'static str {
    crate::contract::export_item(crate::contract::WORKER_INTERFACE, "run")
}

/// 实例化失败时的附加指路：产物按 wasip2 构建（worker linker 只装 WASI 0.3）
///
/// worker 面只装配 p3（[`wasi::add_to_linker_for_worker`]）：wasip2 产物的
/// `wasi:*@0.2.x` import 在 linker 里没有实现，wasmtime 的报错只说「a matching
/// implementation was not found」——用户看不出该重建。命中 p2 线 import 时补一句
/// 重建指引；不是 p2 产物（例如只缺宿主 import）则原样不加，避免误导。
///
/// 判据取 `@0.2.`（不是 `@0.2.0`）：wasip2 产物的接口版本随工具链补丁号走
/// （实测 stable 产物 import 的是 `wasi:io/poll@0.2.9`），只认 0.2.0 会漏。
fn wasip2_artifact_hint(component: &Component, engine: &Engine) -> &'static str {
    let p2 = component
        .component_type()
        .imports(engine)
        .any(|(name, _)| name.starts_with("wasi:") && name.contains("@0.2."));
    if p2 {
        "（该产物按 wasip2 构建：worker 只装 WASI 0.3，请用 wasm32-wasip3 重建 worker 产物）"
    } else {
        ""
    }
}

// ==================== 声明 ====================

/// 一个插件的 worker 声明集：manifest `workers` 块 + 插件包目录
#[derive(Clone, Debug)]
pub struct WorkerSet {
    plugin_dir: PathBuf,
    workers: Vec<WorkerDecl>,
}

impl WorkerSet {
    /// `plugin_dir` 是插件包根目录；worker wasm 固定住其下的 `worker/` 子目录，
    /// 声明里的 `file` 只写文件名
    pub fn new(plugin_dir: impl Into<PathBuf>, workers: Vec<WorkerDecl>) -> Self {
        Self {
            plugin_dir: plugin_dir.into(),
            workers,
        }
    }

    /// 插件包根目录
    pub fn plugin_dir(&self) -> &Path {
        &self.plugin_dir
    }

    /// manifest `workers` 块的条目
    pub fn workers(&self) -> &[WorkerDecl] {
        &self.workers
    }
}

// ==================== 受理 / 终态的数据形状 ====================

/// 一次提交请求（`host-worker.submit` 的入口在主插件调用栈内同步构造）
pub(crate) struct WorkerRequest<'a> {
    /// 提交方插件（worker 私属于它：只有它自己的实例能提交它的 worker）
    pub plugin_id: &'a str,
    /// worker 名（manifest `workers[].name`）
    pub worker: &'a str,
    /// worker 输入（JSON 字符串）
    pub input: String,
    /// 提交方实例持有的宿主上下文端口（终态投递与资源仲裁都按它取）
    pub host: Arc<dyn HostPorts>,
}

/// 在途 job（受理时生成；启动后移交 job 线程独占）
struct WorkerJob {
    job_id: String,
    plugin_id: String,
    plugin_dir: PathBuf,
    decl: WorkerDecl,
    input: String,
    host: Arc<dyn HostPorts>,
    control: Arc<JobControl>,
}

impl WorkerJob {
    /// 诊断标签（日志与 limiter 拒绝点名用）
    fn label(&self) -> String {
        format!("{}/{}/{}", self.plugin_id, self.decl.name, self.job_id)
    }
}

/// job 的协作控制位（调度表与 job 线程共享）
#[derive(Debug, Default)]
struct JobControl {
    /// 提交方取消，或声明插件被替换 / 撤销：结果出来后按 `canceled` 收场
    cancel: AtomicBool,
    /// 终态不再投递：声明插件已被替换 / 撤销，主插件实例侧没有消费方
    abandoned: AtomicBool,
}

/// 调度表里的在途条目（`cancel` / 批量撤销按它找控制位）
struct JobRecord {
    plugin_id: String,
    control: Arc<JobControl>,
}

/// 一笔待投递终态（job 已让出调度表，等待投递线程消费）
struct DeliveryItem {
    job: WorkerJob,
    finished: Finished,
}

/// 调度表：等待队列 + 运行计数 + 在途索引（一把锁护住，临界区内只做内存操作）
#[derive(Default)]
struct QueueState {
    /// 已受理、等待并发位的 job
    waiting: VecDeque<WorkerJob>,
    /// 全局正在运行的 job 数
    running_global: usize,
    /// 各插件正在运行的 job 数（归零即移除）
    running_per_plugin: HashMap<String, usize>,
    /// 全部在途 job（等待 + 运行）
    jobs: HashMap<String, JobRecord>,
    /// 已结束、等待投递线程消费的 job 数（计入在途上限）
    delivering: usize,
}

/// job 的终态（每个 job 恰好落一个）
#[derive(Debug, PartialEq, Eq)]
enum Finished {
    Succeeded(String),
    Failed(String),
    Canceled,
}

impl Finished {
    fn state(&self) -> &'static str {
        match self {
            Self::Succeeded(_) => STATE_SUCCEEDED,
            Self::Failed(_) => STATE_FAILED,
            Self::Canceled => STATE_CANCELED,
        }
    }

    /// 终态事件体：`{ jobId, state, output?, error? }`（成功带 `output`，失败带 `error`）
    fn event(&self, job_id: &str) -> serde_json::Value {
        let mut event = serde_json::Map::new();
        event.insert("jobId".to_string(), job_id.into());
        event.insert("state".to_string(), self.state().into());
        match self {
            Self::Succeeded(output) => {
                event.insert("output".to_string(), output.clone().into());
            }
            Self::Failed(error) => {
                event.insert("error".to_string(), error.clone().into());
            }
            Self::Canceled => {}
        }
        serde_json::Value::Object(event)
    }
}

/// 单个 job 的资源画像（终态落账）
#[derive(Debug, Default)]
struct JobStats {
    /// `run` 本体的墙钟耗时（不含编译与实例化）
    duration: Duration,
    /// `run` 期间消耗的燃料（指令数；看门狗关闭时为 0）
    fuel_consumed: u64,
    /// 线性内存峰值
    memory_peak_bytes: u64,
}

// ==================== 调度器 ====================

/// 调度器运行所需的引擎句柄（运行时壳构造时交入）
pub(crate) struct WorkerRuntimeHandles {
    /// 与主插件共用的 Engine：worker 的栈上限 / 内存预留 / 燃料开关随同一份引擎配置
    pub(crate) engine: Engine,
    /// 只注册了 WASI 的 linker
    pub(crate) linker: Linker<WorkerState>,
    /// 组件 AOT 缓存目录（无头上下文为 `None`，退化为纯编译）
    pub(crate) aot_cache_dir: Option<PathBuf>,
    /// 与运行时壳共享的内核配置：Store 上限每次建 Store 时读快照
    pub(crate) config: Arc<RwLock<CoreConfig>>,
}

impl Clone for WorkerRuntimeHandles {
    fn clone(&self) -> Self {
        Self {
            engine: self.engine.clone(),
            linker: self.linker.clone(),
            aot_cache_dir: self.aot_cache_dir.clone(),
            config: self.config.clone(),
        }
    }
}

/// 已编译的 worker 组件及其新鲜度因子（文件长度 + 修改时刻，口径同 AOT 缓存）
struct CachedComponent {
    source_len: u64,
    source_modified: Option<SystemTime>,
    component: Arc<Component>,
}

/// 调度器计数（纯原子；`snapshot` 导出）
#[derive(Debug, Default)]
struct Stats {
    submitted: AtomicU64,
    succeeded: AtomicU64,
    failed: AtomicU64,
    canceled: AtomicU64,
    rejected_queue_full: AtomicU64,
    spawn_failed: AtomicU64,
    events_dropped: AtomicU64,
    fuel_consumed_total: AtomicU64,
    duration_us_total: AtomicU64,
    memory_peak_bytes_max: AtomicU64,
}

/// worker 调度器：一个运行时壳一份（全局并发上限因此是进程内每个宿主一份）
pub struct WorkerScheduler {
    inner: Arc<SchedulerInner>,
}

struct SchedulerInner {
    handles: WorkerRuntimeHandles,
    /// 各插件的 worker 声明集（激活时登记，停用时撤销）
    declarations: RwLock<HashMap<String, Arc<WorkerSet>>>,
    queue: Mutex<QueueState>,
    /// worker wasm → 已编译组件（同一产物只编译一次）
    compiled: Mutex<HashMap<PathBuf, CachedComponent>>,
    /// 按文件串行化编译的闸门（见 [`SchedulerInner::compile`]）
    compile_gates: Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>,
    /// 待投递终态队列：所有落终态路径只入队，由专用线程串行消费
    delivery_tx: mpsc::Sender<DeliveryItem>,
    stats: Stats,
}

impl WorkerScheduler {
    /// 以运行时壳交入的引擎句柄构建调度器
    ///
    /// 终态投递线程在这里一次启动；启动失败即构建失败，不降级为在调用方线程
    /// 或 job 线程上直接投递（后者会重新引入 guest 栈内重入）。
    pub(crate) fn new(handles: WorkerRuntimeHandles) -> crate::Result<Self> {
        let (delivery_tx, delivery_rx) = mpsc::channel::<DeliveryItem>();
        let inner = Arc::new(SchedulerInner {
            handles,
            declarations: RwLock::new(HashMap::new()),
            queue: Mutex::new(QueueState::default()),
            compiled: Mutex::new(HashMap::new()),
            compile_gates: Mutex::new(HashMap::new()),
            delivery_tx,
            stats: Stats::default(),
        });
        let worker = Arc::downgrade(&inner);
        std::thread::Builder::new()
            .name("wasmnest-worker-deliver".to_string())
            .spawn(move || delivery_loop(worker, delivery_rx))
            .map_err(|error| {
                crate::AppError::Plugin(format!(
                    "worker terminal event delivery thread could not be started: {error}"
                ))
            })?;
        Ok(Self { inner })
    }

    /// 登记一个插件的 worker 声明集（宿主在插件激活时调用）
    ///
    /// 重复登记以最后一次为准。该插件此前提交的在途 job 一并撤销：实例被重建后
    /// 不认识旧 job，旧终态没有消费方。
    pub fn declare(&self, plugin_id: &str, set: WorkerSet) {
        if set.workers.is_empty() {
            tracing::debug!(plugin_id = %plugin_id, "worker declarations registered (none)");
        } else {
            tracing::info!(
                plugin_id = %plugin_id,
                workers = ?set.workers.iter().map(|w| w.name.as_str()).collect::<Vec<_>>(),
                "worker declarations registered"
            );
        }
        self.inner
            .declarations
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(plugin_id.to_string(), Arc::new(set));
        self.inner.abandon_jobs_of(plugin_id);
    }

    /// 撤销一个插件的 worker 声明（宿主在插件停用时调用）
    ///
    /// 在途 job 标记为取消且不再投递；未登记的插件是空操作。
    pub fn forget(&self, plugin_id: &str) {
        let removed = self
            .inner
            .declarations
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(plugin_id);
        if removed.is_some() {
            tracing::info!(plugin_id = %plugin_id, "worker declarations revoked");
        }
        self.inner.abandon_jobs_of(plugin_id);
    }

    /// 后台预热一个插件的 worker 产物
    ///
    /// 编译是首次 submit 的主要冷启动成本：2.6 MB worker 实测全量编译 11.9 s，
    /// 进程内首次使用仍比热态多 130–150 ms。本方法在**独立线程**里把声明的产物
    /// 先编译进 [`SchedulerInner::compiled`]，首次 submit 因此只是一次缓存命中。
    ///
    /// 三条硬约束（验收面）：
    /// - **不阻塞激活**：调用方立即返回，编译在 `wasmnest-worker-prewarm` 线程里跑；
    /// - **不占 job 并发位**：全程不进 [`QueueState`]，与全局 8 / 单插件 4 的并发位无关；
    /// - **失败不致命**：路径非法、产物违规、编译失败一律只记 error 日志，退回
    ///   「首次使用时按现有路径现编」，绝不让插件激活失败。
    ///
    /// 声明已撤销（停用 / 重装）时提前收工：不给已经不存在的插件烧编译。未登记的
    /// 插件是空操作（宿主可能在激活前调用）。
    pub fn prewarm(&self, plugin_id: &str) {
        let set = self
            .inner
            .declarations
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(plugin_id)
            .cloned();
        let Some(set) = set else {
            tracing::debug!(
                plugin_id = %plugin_id,
                "worker prewarm skipped: plugin has no declarations"
            );
            return;
        };
        if set.workers().is_empty() {
            return;
        }

        // 路径判据与 job 执行路径共用（`wasm_path_of`），预热与现编扫的是同一份文件
        let targets: Vec<(String, Result<PathBuf, String>)> = set
            .workers()
            .iter()
            .map(|decl| {
                (
                    decl.name.clone(),
                    SchedulerInner::wasm_path_of(set.plugin_dir(), decl),
                )
            })
            .collect();

        let inner = Arc::downgrade(&self.inner);
        let plugin = plugin_id.to_string();
        let spawned = std::thread::Builder::new()
            .name("wasmnest-worker-prewarm".to_string())
            .spawn(move || prewarm_loop(inner, plugin, targets));
        if let Err(error) = spawned {
            // 线程起不来只损失首用延迟，不影响正确性：退回懒编译
            tracing::warn!(
                plugin_id = %plugin_id,
                workers = set.workers().len(),
                error = %error,
                "worker prewarm thread could not be started; falling back to lazy compile"
            );
        }
    }

    /// 受理一次 worker 运行（`host-worker.submit` 的实现体，权限门在调用点）
    ///
    /// 同步拒绝并说明原因：worker 名未声明 / 输入超限 / 在途 job 数达队列上限。
    /// 受理成功返回 job id，运行期失败经终态事件呈现。
    pub(crate) fn submit(&self, request: WorkerRequest<'_>) -> Result<String, String> {
        let set = self
            .inner
            .declarations
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(request.plugin_id)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "worker '{}' 未声明：插件 '{}' 没有登记 worker 声明\
                     （manifest 缺 workers 块，或插件尚未激活）",
                    request.worker, request.plugin_id
                )
            })?;
        let decl = set
            .workers()
            .iter()
            .find(|worker| worker.name == request.worker)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "worker '{}' 未声明：插件 '{}' 的 manifest workers 块里没有该名",
                    request.worker, request.plugin_id
                )
            })?;
        if request.input.len() > PLUGIN_WORKER_INPUT_MAX_BYTES {
            return Err(format!(
                "worker 输入超限：{} 字节 > 上限 {} 字节",
                request.input.len(),
                PLUGIN_WORKER_INPUT_MAX_BYTES
            ));
        }

        let job_id = uuid::Uuid::new_v4().to_string();
        let control = Arc::new(JobControl::default());
        let job = WorkerJob {
            job_id: job_id.clone(),
            plugin_id: request.plugin_id.to_string(),
            plugin_dir: set.plugin_dir().to_path_buf(),
            decl,
            input: request.input,
            host: request.host,
            control: control.clone(),
        };
        {
            let mut queue = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
            let in_flight = queue.waiting.len() + queue.running_global + queue.delivering;
            if in_flight >= PLUGIN_WORKER_QUEUE_DEPTH {
                drop(queue);
                self.inner
                    .stats
                    .rejected_queue_full
                    .fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "worker 队列已满：在途 job 数已达 {}，稍后重试",
                    PLUGIN_WORKER_QUEUE_DEPTH
                ));
            }
            queue.waiting.push_back(job);
            queue.jobs.insert(
                job_id.clone(),
                JobRecord {
                    plugin_id: request.plugin_id.to_string(),
                    control,
                },
            );
        }
        self.inner.stats.submitted.fetch_add(1, Ordering::Relaxed);
        // 受理即尝试启动：并发位有空就立刻起线程，没有就留在队列里等补位
        self.inner.pump();
        Ok(job_id)
    }

    /// 标记取消一个 job（`host-worker.cancel` 的实现体，权限门在调用点）
    ///
    /// 只能取消本插件提交的 job。排队中的 job 立即以 `canceled` 收场；运行中的
    /// 靠燃料自然终结后按 `canceled` 收场，输出丢弃。job 不存在或已结束即报错。
    pub(crate) fn cancel(&self, plugin_id: &str, job_id: &str) -> Result<(), String> {
        {
            let queue = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
            let Some(record) = queue.jobs.get(job_id) else {
                return Err(format!("worker job '{job_id}' 不存在或已结束"));
            };
            if record.plugin_id != plugin_id {
                return Err(format!(
                    "worker job '{job_id}' 不属于插件 '{plugin_id}'（worker 私属于声明插件）"
                ));
            }
            record.control.cancel.store(true, Ordering::SeqCst);
        }
        self.inner.settle_canceled_waiting();
        Ok(())
    }

    /// 记录一笔终态未投递（宿主投递实现调用：guest 未导出回调 / 实例已停用）
    #[cfg_attr(not(feature = "desktop-assembly"), allow(dead_code))]
    pub(crate) fn record_events_dropped(&self) {
        self.inner
            .stats
            .events_dropped
            .fetch_add(1, Ordering::Relaxed);
    }

    /// 调度器计数快照（诊断与测试断言）
    pub fn snapshot(&self) -> WorkerStats {
        let queue = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
        let stats = &self.inner.stats;
        WorkerStats {
            submitted: stats.submitted.load(Ordering::Relaxed),
            succeeded: stats.succeeded.load(Ordering::Relaxed),
            failed: stats.failed.load(Ordering::Relaxed),
            canceled: stats.canceled.load(Ordering::Relaxed),
            rejected_queue_full: stats.rejected_queue_full.load(Ordering::Relaxed),
            spawn_failed: stats.spawn_failed.load(Ordering::Relaxed),
            events_dropped: stats.events_dropped.load(Ordering::Relaxed),
            fuel_consumed_total: stats.fuel_consumed_total.load(Ordering::Relaxed),
            duration_us_total: stats.duration_us_total.load(Ordering::Relaxed),
            memory_peak_bytes_max: stats.memory_peak_bytes_max.load(Ordering::Relaxed),
            waiting: queue.waiting.len() as u64,
            running: queue.running_global as u64,
            delivering: queue.delivering as u64,
        }
    }
}

/// 调度器对 `host-worker` 入口的端口实现
///
/// `host_api` 侧只认 [`crate::host_api::context::WorkerSchedulerPort`]，不认本类型；受理
/// 与取消的机制本体仍是上面两个固有方法（`WorkerScheduler::submit` /
/// `WorkerScheduler::cancel`），本 impl 只做参数形状转换。
impl crate::host_api::context::WorkerSchedulerPort for WorkerScheduler {
    fn submit(
        &self,
        plugin_id: &str,
        worker: &str,
        input: String,
        host: Arc<dyn HostPorts>,
    ) -> Result<String, String> {
        WorkerScheduler::submit(
            self,
            WorkerRequest {
                plugin_id,
                worker,
                input,
                host,
            },
        )
    }

    fn cancel(&self, plugin_id: &str, job_id: &str) -> Result<(), String> {
        WorkerScheduler::cancel(self, plugin_id, job_id)
    }
}

/// 调度器计数快照
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkerStats {
    /// 累计受理的 job 数
    pub submitted: u64,
    /// 以 `succeeded` 收场的 job 数
    pub succeeded: u64,
    /// 以 `failed` 收场的 job 数
    pub failed: u64,
    /// 以 `canceled` 收场的 job 数（含因声明撤销而撤销的）
    pub canceled: u64,
    /// 提交时因在途 job 数达队列上限被同步拒绝的次数
    pub(crate) rejected_queue_full: u64,
    /// 因线程启动失败而以 `failed` 收场的 job 数
    pub(crate) spawn_failed: u64,
    /// 终态未投递的 job 数（声明插件被替换 / 撤销、宿主没有可用的投递出口，
    /// 或投递到 guest 失败）
    pub(crate) events_dropped: u64,
    /// 全部已结束 job 的 `run` 燃料消耗之和（指令数）
    pub fuel_consumed_total: u64,
    /// 全部已结束 job 的 `run` 墙钟耗时之和（微秒）
    pub duration_us_total: u64,
    /// 单个 job 线性内存峰值的最大值
    pub(crate) memory_peak_bytes_max: u64,
    /// 当前等待并发位的 job 数
    pub waiting: u64,
    /// 当前正在运行的 job 数
    pub running: u64,
    /// 已结束、等待投递线程消费的 job 数
    pub(crate) delivering: u64,
}

impl SchedulerInner {
    /// 把等待队列里拿得到并发位的 job 依次启动
    ///
    /// 取位在同一次临界区内完成，所以 `submit` 返回时 `running` / `waiting` 计数已是
    /// 终值，与 job 线程实际的启动快慢无关。并发位已满的插件不挡后面的其它插件：
    /// 每轮取的是**第一个可运行**的 job。
    fn pump(self: &Arc<Self>) {
        loop {
            let ready = {
                let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                if queue.running_global >= PLUGIN_WORKER_MAX_CONCURRENT_GLOBAL {
                    break;
                }
                let Some(index) = queue.waiting.iter().position(|job| {
                    queue
                        .running_per_plugin
                        .get(&job.plugin_id)
                        .copied()
                        .unwrap_or(0)
                        < PLUGIN_WORKER_MAX_CONCURRENT_PER_PLUGIN
                }) else {
                    break;
                };
                let job = queue
                    .waiting
                    .remove(index)
                    .expect("index came from position");
                queue.running_global += 1;
                *queue
                    .running_per_plugin
                    .entry(job.plugin_id.clone())
                    .or_insert(0) += 1;
                job
            };
            // 临界区外启动线程；失败则该 job 以 failed 收场（占用过的并发位随即归还）
            let handoff = Arc::new(Mutex::new(Some(ready)));
            if let Err(reason) = spawn_job_thread(self, &handoff) {
                tracing::error!(reason = %reason, "worker job thread could not be started");
                self.stats.spawn_failed.fetch_add(1, Ordering::Relaxed);
                let unstarted = handoff
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .expect("the job stays in the handoff slot when the thread could not start");
                let failed = Finished::Failed(format!("worker job 线程启动失败: {reason}"));
                self.settle_started(unstarted, failed, JobStats::default());
            }
        }
    }

    /// 启动后的 job 落终态：归还并发位 → 补位 → 入投递队列
    ///
    /// 补位排在入队之前：投递线程可能因背压阻塞，不该拖住别的 job 起跑。终态
    /// 入队是纯内存操作，不阻塞调用方线程（cancel 可能在 guest 调用栈内）。
    fn settle_started(self: &Arc<Self>, job: WorkerJob, finished: Finished, stats: JobStats) {
        {
            let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            queue.running_global = queue.running_global.saturating_sub(1);
            if let Some(running) = queue.running_per_plugin.get_mut(&job.plugin_id) {
                *running = running.saturating_sub(1);
                if *running == 0 {
                    queue.running_per_plugin.remove(&job.plugin_id);
                }
            }
            queue.jobs.remove(&job.job_id);
            queue.delivering += 1;
        }
        self.pump();
        self.settle(job, finished, stats);
    }

    /// 等待中的 job 直接落终态（未占用并发位，只摘队列与索引）
    fn settle_waiting(&self, job: WorkerJob, finished: Finished) {
        {
            let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            queue.jobs.remove(&job.job_id);
            queue.delivering += 1;
        }
        self.settle(job, finished, JobStats::default());
    }

    /// 已让出调度表的 job 落账并入投递队列
    fn settle(&self, job: WorkerJob, finished: Finished, stats: JobStats) {
        match &finished {
            Finished::Succeeded(_) => self.stats.succeeded.fetch_add(1, Ordering::Relaxed),
            Finished::Failed(_) => self.stats.failed.fetch_add(1, Ordering::Relaxed),
            Finished::Canceled => self.stats.canceled.fetch_add(1, Ordering::Relaxed),
        };
        self.stats
            .fuel_consumed_total
            .fetch_add(stats.fuel_consumed, Ordering::Relaxed);
        self.stats
            .duration_us_total
            .fetch_add(stats.duration.as_micros() as u64, Ordering::Relaxed);
        self.stats
            .memory_peak_bytes_max
            .fetch_max(stats.memory_peak_bytes, Ordering::Relaxed);
        tracing::info!(
            plugin_id = %job.plugin_id,
            worker = %job.decl.name,
            job_id = %job.job_id,
            state = %finished.state(),
            run_ms = %stats.duration.as_millis(),
            fuel_consumed = stats.fuel_consumed,
            memory_peak_bytes = stats.memory_peak_bytes,
            "worker job finished"
        );
        self.enqueue_delivery(job, finished);
    }

    /// 把终态放进投递队列（非阻塞；投递由专用线程串行执行）
    fn enqueue_delivery(&self, job: WorkerJob, finished: Finished) {
        let plugin_id = job.plugin_id.clone();
        let job_id = job.job_id.clone();
        if self
            .delivery_tx
            .send(DeliveryItem { job, finished })
            .is_err()
        {
            self.stats.events_dropped.fetch_add(1, Ordering::Relaxed);
            self.finish_delivery();
            tracing::error!(
                plugin_id = %plugin_id,
                job_id = %job_id,
                "worker terminal event delivery channel is closed; event dropped"
            );
        }
    }

    /// 投递线程完成一笔（或入队失败）后归还在途计数
    fn finish_delivery(&self) {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.delivering = queue.delivering.saturating_sub(1);
    }

    /// 把等待队列里已被取消的 job 立即收场（不必等调度轮到它们）
    fn settle_canceled_waiting(&self) {
        let canceled: VecDeque<WorkerJob> = {
            let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            let (canceled, remaining) = queue
                .waiting
                .drain(..)
                .partition(|job| job.control.cancel.load(Ordering::SeqCst));
            queue.waiting = remaining;
            canceled
        };
        for job in canceled {
            self.settle_waiting(job, Finished::Canceled);
        }
    }

    /// 撤销一个插件的全部在途 job：标记取消且不再投递
    fn abandon_jobs_of(&self, plugin_id: &str) {
        let controls: Vec<Arc<JobControl>> = {
            let queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            queue
                .jobs
                .values()
                .filter(|record| record.plugin_id == plugin_id)
                .map(|record| record.control.clone())
                .collect()
        };
        for control in &controls {
            control.abandoned.store(true, Ordering::SeqCst);
            control.cancel.store(true, Ordering::SeqCst);
        }
        self.settle_canceled_waiting();
    }

    /// 终态投递：经提交方实例的宿主上下文取 `PluginServices`，交给宿主路由到
    /// 可选导出 `events-worker#on-worker-event`
    fn deliver(&self, job: &WorkerJob, finished: Finished) {
        if job.control.abandoned.load(Ordering::SeqCst) {
            self.stats.events_dropped.fetch_add(1, Ordering::Relaxed);
            tracing::info!(
                plugin_id = %job.plugin_id,
                job_id = %job.job_id,
                "worker job terminal event not delivered: declaring plugin was replaced or revoked"
            );
            return;
        }
        let host = job.host.clone();
        let services = block_on_async(async move {
            wasmnest_host_kit::ports::downcast_host::<WasmHostContext>(&*host)
                .services()
                .await
        });
        let Some(services) = services else {
            self.stats.events_dropped.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                plugin_id = %job.plugin_id,
                job_id = %job.job_id,
                state = %finished.state(),
                "worker job terminal event dropped: host services are not injected"
            );
            return;
        };
        services.dispatch_worker_event(job.plugin_id.clone(), finished.event(&job.job_id));
    }

    // ==================== job 线程体 ====================

    /// job 线程体：执行 job 并落终态。宿主侧 panic 收敛为该 job 的 `failed` 终态，
    /// 不让线程带着未归还的并发位悄悄退出。
    fn run_job(self: &Arc<Self>, job: WorkerJob) {
        let executed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.execute(&job)));
        let (finished, stats) = match executed {
            Ok(outcome) => outcome,
            Err(payload) => {
                let message = crate::runtime::panic_payload_to_string(&payload);
                tracing::error!(
                    job = %job.label(),
                    panic = %message,
                    "worker job thread panicked"
                );
                (
                    Finished::Failed(format!("宿主 worker job 线程 panic: {message}")),
                    JobStats::default(),
                )
            }
        };
        self.settle_started(job, finished, stats);
    }

    /// 在当前线程执行一个 job：编译 → 新建 Store → 实例化 → `run` → 丢弃 Store
    fn execute(&self, job: &WorkerJob) -> (Finished, JobStats) {
        let mut stats = JobStats::default();
        let outcome = self.run_worker(job, &mut stats);
        // 取消标记先于结果判定：被取消的 job 无论 `run` 成功还是 trap 都按 canceled 收场
        let finished = if job.control.cancel.load(Ordering::SeqCst) {
            Finished::Canceled
        } else {
            match outcome {
                Ok(output) => Finished::Succeeded(output),
                Err(reason) => Finished::Failed(reason),
            }
        };
        (finished, stats)
    }

    fn run_worker(&self, job: &WorkerJob, stats: &mut JobStats) -> Result<String, String> {
        let wasm_path = self.worker_wasm_path(job)?;
        let component = self.compile(&wasm_path)?;
        let host_ctx: &WasmHostContext = wasmnest_host_kit::ports::downcast_host(&*job.host);

        let (limits, fuel_enabled) = {
            let config = self
                .handles
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner());
            (
                host_ctx.security().resolve_store_limits(
                    &job.plugin_id,
                    &config.store,
                    job.decl.resource_overrides.as_ref(),
                ),
                config.engine.consume_fuel,
            )
        };
        let metrics = Arc::new(PluginMetrics::default());
        let state = WorkerState {
            label: job.label(),
            wasi: Mutex::new(WasiSlot {
                ctx: wasi::empty_ctx(),
                table: wasmtime::component::ResourceTable::new(),
            }),
            limits,
            fuel_enabled,
            metrics: metrics.clone(),
        };
        let mut store =
            engine::new_store(&self.handles.engine, state).map_err(|e| e.to_string())?;
        let instance = engine::instantiate(
            &mut store,
            &self.handles.linker,
            &component,
            InstantiateMode::Async,
        )
        .map_err(|e| {
            // 报错本身只有「unknown import」：wasip2 产物命中 p2 面缺失时补重建指引
            format!(
                "worker 实例化失败: {e:#}{}",
                wasip2_artifact_hint(&component, &self.handles.engine)
            )
        })?;
        // 导出名用 `ItemName` 路径语法（接口导出是嵌套实例形态，平名恒不命中）
        let export: wasmtime::component::wit_parser::ItemName = run_export_name()
            .parse()
            .map_err(|e| format!("worker 导出名非法: {e}"))?;
        let run = instance
            .get_typed_func::<(String,), (String,)>(&mut store, &export)
            .map_err(|e| {
                format!(
                    "worker 未导出 `{}`（产物不是 worker 组件，或与宿主的契约版本不一致）: {e}",
                    run_export_name()
                )
            })?;
        // 实例化消耗过首调用预算：`run` 前续回满额，预算只约束这一次调用
        engine::refill_call_fuel(&mut store).map_err(|e| e.to_string())?;
        let fuel_budget = store
            .data()
            .store_limits()
            .fuel_budget_for(crate::config::plugin_debug_mode());

        let started = Instant::now();
        let input = job.input.clone();
        let result = block_on_async(async { run.call_async(&mut store, (input,)).await });
        stats.duration = started.elapsed();
        if fuel_enabled {
            if let Ok(remaining) = store.get_fuel() {
                stats.fuel_consumed = fuel_budget.saturating_sub(remaining);
            }
        }
        stats.memory_peak_bytes = metrics.snapshot().memory_peak_bytes;
        // 用完即弃：线性内存随 Store 释放，且先于任何终态处理（投递可能因背压阻塞，
        // 不带着内存等）。`run` / `instance` 只是不持有资源的句柄。
        drop(store);

        let (output,) = result.map_err(|trap| {
            // 原因分类用全链文本（Display 只有顶层回溯，真正原因在 `Caused by` 里）
            let kind = TrapKind::classify(&format!("{trap:#}"));
            tracing::error!(
                worker = %job.label(),
                trap = %trap,
                trap_detail = ?trap,
                trap_kind = ?kind,
                "worker run() trapped"
            );
            format!("worker run() 失败: {}", trap.root_cause())
        })?;
        if output.len() > PLUGIN_WORKER_OUTPUT_MAX_BYTES {
            return Err(format!(
                "worker 输出超限：{} 字节 > 上限 {} 字节",
                output.len(),
                PLUGIN_WORKER_OUTPUT_MAX_BYTES
            ));
        }
        Ok(output)
    }

    /// worker wasm 的落点（`<插件包>/worker/<file>`），并确认它没有经符号链接
    /// 逃出插件包目录
    ///
    /// 清单校验已拒绝 `file` 带路径成分；这里与主 wasm 同款做装载期双保险——
    /// 插件目录里的符号链接仍可能把 worker wasm 指到目录外。
    fn worker_wasm_path(&self, job: &WorkerJob) -> Result<PathBuf, String> {
        Self::wasm_path_of(&job.plugin_dir, &job.decl)
    }

    /// `(插件包根, 声明) → worker wasm 路径`——job 执行与后台预热共用同一条判据
    ///
    /// 两处各写一份的后果是「预热编译的文件」与「job 执行的文件」可能分叉（预热白烧，
    /// 且首用延迟原样存在），因此路径校验只保留这一份。
    fn wasm_path_of(plugin_dir: &Path, decl: &WorkerDecl) -> Result<PathBuf, String> {
        let path = plugin_dir.join("worker").join(&decl.file);
        let inside = match (plugin_dir.canonicalize(), path.canonicalize()) {
            (Ok(root), Ok(file)) => file.starts_with(&root),
            _ => false,
        };
        if !inside {
            return Err(format!(
                "worker wasm 不可读或逃出插件包目录，拒绝执行: {}",
                path.display()
            ));
        }
        Ok(path)
    }

    /// 取 worker wasm 对应的已编译组件
    ///
    /// 同一产物只编译一次并常驻（新鲜度因子与 AOT 缓存同口径：文件长度 + 修改
    /// 时刻，变了就重编）。编译按文件串行化：冷启动时同一 worker 的多个 job 会
    /// 同时到来，各编各的既浪费，也会并发写同一个 AOT 缓存临时文件。
    fn compile(&self, path: &Path) -> Result<Arc<Component>, String> {
        let gate = {
            let mut gates = self.compile_gates.lock().unwrap_or_else(|e| e.into_inner());
            gates
                .entry(path.to_path_buf())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _serial = gate.lock().unwrap_or_else(|e| e.into_inner());

        let source = std::fs::metadata(path).map_err(|e| format!("读取 worker wasm 失败: {e}"))?;
        let source_len = source.len();
        let source_modified = source.modified().ok();
        let fresh = self
            .compiled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .is_some_and(|cached| {
                cached.source_len == source_len && cached.source_modified == source_modified
            });
        if !fresh {
            let component = engine::compile_component_from_file(
                &self.handles.engine,
                self.handles.aot_cache_dir.as_deref(),
                path,
            )
            .map_err(|e| e.to_string())?;
            self.compiled
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    path.to_path_buf(),
                    CachedComponent {
                        source_len,
                        source_modified,
                        component: Arc::new(component),
                    },
                );
        }
        Ok(self
            .compiled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .expect("worker component was just inserted")
            .component
            .clone())
    }
}

/// 预热线程体：逐条编译声明产物，失败只记日志
///
/// 与 job 线程的区别是刻意的：这里不取并发位、不建 Store、不跑 guest——只把
/// 组件编译进备忘。声明在预热途中被撤销（停用 / 重装）即收工，避免给已经不存在的
/// 插件继续烧编译。
fn prewarm_loop(
    inner: Weak<SchedulerInner>,
    plugin_id: String,
    targets: Vec<(String, Result<PathBuf, String>)>,
) {
    let Some(inner) = inner.upgrade() else {
        return;
    };
    let started = Instant::now();
    let total = targets.len();
    let mut compiled = 0usize;
    let mut failed = 0usize;
    for (name, target) in targets {
        let still_declared = inner
            .declarations
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&plugin_id);
        if !still_declared {
            tracing::debug!(
                plugin_id = %plugin_id,
                compiled,
                processed = compiled + failed,
                total,
                "worker prewarm aborted: declarations revoked"
            );
            return;
        }
        match target.and_then(|path| inner.compile(&path).map(|_| ())) {
            Ok(()) => compiled += 1,
            Err(error) => {
                failed += 1;
                // 不致命：首次 submit 仍会走同一条编译路径并给出同样的失败
                tracing::error!(
                    plugin_id = %plugin_id,
                    worker = %name,
                    error = %error,
                    "worker prewarm failed; first submit will fall back to lazy compile"
                );
            }
        }
    }
    tracing::info!(
        plugin_id = %plugin_id,
        workers = total,
        compiled,
        failed,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "worker prewarm finished"
    );
}

/// 终态投递线程体：串行消费投递队列；单笔投递 panic 只丢该笔并计数，不杀线程
fn delivery_loop(inner: Weak<SchedulerInner>, rx: mpsc::Receiver<DeliveryItem>) {
    while let Ok(item) = rx.recv() {
        let Some(inner) = inner.upgrade() else {
            break;
        };
        let DeliveryItem { job, finished } = item;
        let delivered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            inner.deliver(&job, finished);
        }));
        if delivered.is_err() {
            inner.stats.events_dropped.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                plugin_id = %job.plugin_id,
                job_id = %job.job_id,
                "worker terminal event delivery panicked; event dropped"
            );
        }
        inner.finish_delivery();
    }
}

/// 起一条专用线程跑槽里的 job
///
/// 交接槽由调用方建好并持着 job：线程体启动时从槽里取走；线程起不来时 job 留在
/// 槽里，调用方取回让它落终态。
fn spawn_job_thread(
    inner: &Arc<SchedulerInner>,
    handoff: &Arc<Mutex<Option<WorkerJob>>>,
) -> Result<(), String> {
    let for_thread = Arc::clone(handoff);
    let inner = Arc::clone(inner);
    std::thread::Builder::new()
        .name("wasmnest-worker-job".to_string())
        .spawn(move || {
            let job = for_thread
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .expect("the job is handed over exactly once");
            inner.run_job(job);
        })
        .map(|_| ())
        .map_err(|error| format!("无法启动线程: {error}"))
}

// ==================== worker job 的 Store 数据体 ====================

/// worker job 的 Store 数据体：WASI 槽 + 资源上限 + 燃料开关 + job 级指标
///
/// 刻意**不持有宿主端口**：worker linker 不注册任何宿主函数，job 线程在类型上
/// 就触达不到宿主子系统。
pub(crate) struct WorkerState {
    /// 诊断标签（`<插件 id>/<worker 名>/<job id>`）：limiter 拒绝与燃料错误点名用
    label: String,
    /// WASI 槽（空上下文：worker 没有预打开目录）
    wasi: Mutex<WasiSlot>,
    /// 资源上限快照（经安全模块仲裁：只能比主插件更紧）
    limits: StoreLimits,
    /// 燃料看门狗是否开启（引擎级开关在数据体上的投影）
    fuel_enabled: bool,
    /// job 级指标：每 job 一份，不并入主插件实例的指标（worker trap 是 job 级失败）
    metrics: Arc<PluginMetrics>,
}

impl StoreProfile for WorkerState {
    fn store_limits(&self) -> &StoreLimits {
        &self.limits
    }

    fn fuel_enabled(&self) -> bool {
        self.fuel_enabled
    }

    fn store_metrics(&self) -> &Arc<PluginMetrics> {
        &self.metrics
    }

    fn store_owner(&self) -> &str {
        &self.label
    }
}

impl wasmtime_wasi::WasiView for WorkerState {
    fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
        let slot = self.wasi.get_mut().unwrap_or_else(|e| e.into_inner());
        wasmtime_wasi::WasiCtxView {
            ctx: &mut slot.ctx,
            table: &mut slot.table,
        }
    }
}

impl ResourceLimiter for WorkerState {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.limits.max_memory_bytes {
            tracing::warn!(
                worker = %self.label,
                desired_bytes = desired,
                max_bytes = self.limits.max_memory_bytes,
                "worker memory growth denied by resource limiter"
            );
            self.metrics.record_memory_denied();
            Ok(false)
        } else {
            self.metrics.record_memory_growth(desired);
            Ok(true)
        }
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.limits.max_table_entries {
            tracing::warn!(
                worker = %self.label,
                desired_entries = desired,
                max_entries = self.limits.max_table_entries,
                "worker table growth denied by resource limiter"
            );
            self.metrics.record_table_denied();
            Ok(false)
        } else {
            Ok(true)
        }
    }
}

// 用例经 `crate::test_support::setup_wasm_runtime` 取夹具：桌面面提供完整夹具，
// 纯移动面（`test-support`）由 `bare_runtime` 提供同签名的最小夹具；零 feature
// 形态两者都不装（`test_support` 整模块缺席），故与「任一 feature」同门控。
#[cfg(all(test, any(feature = "desktop-assembly", feature = "test-support")))]
#[path = "../tests/exec/worker/tests.rs"]
mod tests;
