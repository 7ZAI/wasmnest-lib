//! `host-pty-stream` 域机制：PTY 输出环 → WS 客户端的宿主侧搬运
//!
//! ## 为什么要有这一层
//!
//! 插件（wasm）自己搬运时，每 16 KiB 要跨边界两次：`ring-fetch` 把字节复制进
//! guest 线性内存，随后 `send-binary-to-client` 再复制回宿主。搬运节奏还绑在插件
//! 的调度 tick / 限频通知上。本模块把**机械搬运**（读环、算窗口、发帧）留在宿主
//! 进程内，插件只保留策略：订阅 / 重放起点 / 客户端确认换算 / 环淘汰重锚 /
//! 停止帧 / 输入转发。
//!
//! ## 帧语义
//!
//! 宿主只发**二进制帧**，内容与 `ring-fetch` 返回的字节逐字相同；不生成任何
//! 文本控制帧（`subscribed` / `ring_resync` / `error` / `session_stopped` 仍归插件）。
//! 两条路径共用同一客户端出站队列，入队顺序即投递顺序。
//!
//! ## 截断
//!
//! 环淘汰使请求游标落后于驻留起点时，搬运流**停住并置 `truncated`**，不发送残缺
//! 数据。插件经 [`status`] 读到缺口（`gapFrom` / `blockStart`），按自己的协议发
//! `ring_resync` 与清屏字节，再重新 [`attach`] 到新基准。
//!
//! ## 背压
//!
//! 窗口参数由插件给出（`highWaterBytes` / `lowWaterBytes` / `parkMaxCycles`），
//! 本模块只执行双水位迟滞与抗死锁逃生：正常背压让数据留在环里等 ack 回落，
//! 连续抑制超上限强制放行一轮（失败模式必须是「多发」而不是「永久静默」）。
//!
//! ## 收尾
//!
//! [`detach`] 只停流并保证搬运任务已退出（不再有并发发货），**不消费环、不补发
//! 残留字节**——退出尾帧由插件按自己的协议（含重锚帧与清屏顺序）取净。

use std::collections::HashMap;
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::plugin_binding::ports::{BoxedTask, PtyStreamPorts};
use crate::plugin_binding::registry;
use crate::wire::PERMISSION_PTY_IO;
use crate::PtyRing;
use wasmnest_base::constants::PLUGIN_PTY_RING_FETCH_MAX_BYTES;

/// 流句柄前缀（`ptys-<uuid>`）
const STREAM_PREFIX: &str = "ptys-";

/// 缺省轮询间隔（ms）：无新字节时的唤醒节奏。10 ms 已远优于 1 s 调度 tick，
/// 同时避免空闲连接忙转。
const DEFAULT_POLL_MS: u64 = 10;
const MIN_POLL_MS: u64 = 2;
const MAX_POLL_MS: u64 = 250;

/// 缺省抗死锁逃生轮数（与插件侧原窗口参数同口径）
const DEFAULT_PARK_MAX_CYCLES: u32 = 4;

/// 发送失败后的退避（客户端出站队列满 / 连接正在关闭）
const SEND_RETRY: Duration = Duration::from_millis(20);

/// 连续发送失败上限：超过即判流死亡——搬运任务退出并把句柄从注册表摘除，
/// 插件下次 `status` / `detach` 得到 `not found`（流已消失）
///
/// 50 × 20 ms ≈ 1 s：足以跨过瞬时队列满，又不会让死连接长期空转。
const MAX_SEND_FAILURES: u32 = 50;

/// `detach` 等待搬运任务退出的上限（任务最坏在一个轮询间隔 + 一次发送内退出）
const DETACH_WAIT: Duration = Duration::from_secs(2);

/// 空闲多久后检查句柄是否仍在册（插件漏停流时的自愈判据）
const IDLE_LIVENESS: Duration = Duration::from_secs(3);

/// `attach` 的 config-json（camelCase）
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StreamConfig {
    /// 首字节的环绝对偏移（插件完成重放对齐后给出）
    from_offset: u64,
    /// 单次搬运窗口（上限 = 宿主单次拉取上限）
    #[serde(default = "default_chunk_bytes")]
    chunk_bytes: u32,
    /// 未确认积压达到它 → 进入驻留（抑制新数据）
    #[serde(default = "default_high_water")]
    high_water_bytes: u64,
    /// 驻留后未确认低于它 → 解除驻留
    #[serde(default = "default_low_water")]
    low_water_bytes: u64,
    /// 连续抑制轮数上限（超过即强制放行一轮）
    #[serde(default = "default_park_max_cycles")]
    park_max_cycles: u32,
    /// 无新字节时的轮询间隔（ms）
    #[serde(default = "default_poll_ms")]
    poll_ms: u64,
}

fn default_chunk_bytes() -> u32 {
    PLUGIN_PTY_RING_FETCH_MAX_BYTES
}

fn default_high_water() -> u64 {
    128 * 1024
}

fn default_low_water() -> u64 {
    64 * 1024
}

fn default_park_max_cycles() -> u32 {
    DEFAULT_PARK_MAX_CYCLES
}

fn default_poll_ms() -> u64 {
    DEFAULT_POLL_MS
}

impl StreamConfig {
    /// 参数仲裁：非法配置显性报错，不静默夹取（夹取会让插件按错误假设规划窗口）
    fn validate(self) -> Result<Self, String> {
        if self.chunk_bytes == 0 || self.chunk_bytes > PLUGIN_PTY_RING_FETCH_MAX_BYTES {
            return Err(format!(
                "invalid pty stream config: chunkBytes must be 1..={PLUGIN_PTY_RING_FETCH_MAX_BYTES}, got {}",
                self.chunk_bytes
            ));
        }
        if self.high_water_bytes == 0
            || self.low_water_bytes >= self.high_water_bytes
            || self.high_water_bytes < u64::from(self.chunk_bytes)
        {
            return Err(format!(
                "invalid pty stream config: require chunkBytes <= highWaterBytes and lowWaterBytes < highWaterBytes, got chunk={}, low={}, high={}",
                self.chunk_bytes, self.low_water_bytes, self.high_water_bytes
            ));
        }
        if self.park_max_cycles == 0 {
            return Err("invalid pty stream config: parkMaxCycles must be >= 1".to_string());
        }
        if self.poll_ms < MIN_POLL_MS || self.poll_ms > MAX_POLL_MS {
            return Err(format!(
                "invalid pty stream config: pollMs must be {MIN_POLL_MS}..={MAX_POLL_MS}, got {}",
                self.poll_ms
            ));
        }
        Ok(self)
    }
}

/// 环淘汰缺口（插件据此发重锚帧）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Truncation {
    /// 请求游标（缺口起点）
    gap_from: u64,
    /// 环现存最早字节（新基准）
    block_start: u64,
}

/// 单流的搬运推进态
#[derive(Debug)]
struct StreamState {
    cursor: u64,
    pushed: u64,
    acked: u64,
    parked: bool,
    park_cycles: u32,
    park_count: u64,
    unpark_count: u64,
    throttled_cycles: u64,
    forced_drains: u64,
    truncation: Option<Truncation>,
    stop: bool,
    sent_bytes: u64,
    chunks: u64,
    send_failures: u32,
    dead: Option<String>,
}

/// 窗口裁决（双水位迟滞 + 抗死锁逃生）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    Allow,
    AllowForced,
    Throttle,
}

impl StreamState {
    fn new(from_offset: u64) -> Self {
        Self {
            cursor: from_offset,
            pushed: from_offset,
            acked: from_offset,
            parked: false,
            park_cycles: 0,
            park_count: 0,
            unpark_count: 0,
            throttled_cycles: 0,
            forced_drains: 0,
            truncation: None,
            stop: false,
            sent_bytes: 0,
            chunks: 0,
            send_failures: 0,
            dead: None,
        }
    }

    /// 裁决本轮是否放行，并按结果推进驻留态与计数
    ///
    /// 与插件侧原水位逻辑同语义：驻留中跌破下沿才解除；驻留期连续抑制超过
    /// `park_max_cycles` 强制放行一轮（**不清驻留态**：强制只是本轮破例，
    /// 抑制状态要延续到 ack 真的回落，否则一次驻留会被数成多次）。
    fn gate(&mut self, cfg: &StreamConfig) -> Gate {
        let unacked = self.pushed.saturating_sub(self.acked);
        if self.parked {
            if unacked < cfg.low_water_bytes {
                self.parked = false;
                self.unpark_count += 1;
                self.park_cycles = 0;
                return Gate::Allow;
            }
            self.park_cycles = self.park_cycles.saturating_add(1);
            if self.park_cycles > cfg.park_max_cycles {
                self.park_cycles = 0;
                self.forced_drains += 1;
                return Gate::AllowForced;
            }
            self.throttled_cycles += 1;
            return Gate::Throttle;
        }
        if unacked >= cfg.high_water_bytes {
            self.parked = true;
            self.park_count += 1;
            self.park_cycles = 1;
            self.throttled_cycles += 1;
            return Gate::Throttle;
        }
        Gate::Allow
    }
}

/// 一条搬运流（注册表条目）
struct StreamHandle {
    id: String,
    owner: String,
    pty_id: String,
    endpoint_id: String,
    client_id: String,
    config: StreamConfig,
    ring: Arc<Mutex<PtyRing>>,
    state: Mutex<StreamState>,
    /// 停止信号（`stop()` 立刻唤醒空闲等待的搬运任务，不让 detach 白等一个轮询周期）
    wake: tokio::sync::Notify,
    done: Mutex<bool>,
    done_cv: Condvar,
}

impl StreamHandle {
    fn stop(&self) {
        lock(&self.state).stop = true;
        self.wake.notify_one();
    }

    /// 等待「有新字节 / 被叫停」：最多等一个轮询周期
    async fn idle(&self, poll: Duration) {
        let _ = tokio::time::timeout(poll, self.wake.notified()).await;
    }

    /// 等搬运任务退出；返回 `true` = 已确认退出（`false` = 超时，仍有并发发送风险）
    fn wait_done(&self, timeout: Duration) -> bool {
        let done = lock(&self.done);
        let (done, _) = self
            .done_cv
            .wait_timeout_while(done, timeout, |flag| !*flag)
            .unwrap_or_else(|e| e.into_inner());
        *done
    }

    fn status(&self) -> StreamStatus {
        let state = lock(&self.state);
        StreamStatus {
            stream_id: self.id.clone(),
            pty_id: self.pty_id.clone(),
            endpoint_id: self.endpoint_id.clone(),
            client_id: self.client_id.clone(),
            cursor: state.cursor,
            pushed: state.pushed,
            acked: state.acked,
            unacked: state.pushed.saturating_sub(state.acked),
            parked: state.parked,
            park_count: state.park_count,
            unpark_count: state.unpark_count,
            throttled_cycles: state.throttled_cycles,
            forced_drains: state.forced_drains,
            truncated: state.truncation.is_some(),
            gap_from: state.truncation.map(|t| t.gap_from),
            block_start: state.truncation.map(|t| t.block_start),
            sent_bytes: state.sent_bytes,
            chunks: state.chunks,
            send_failures: state.send_failures,
            dead: state.dead.clone(),
        }
    }
}

/// `status` / `detach` 的返回形状（camelCase JSON）
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamStatus {
    stream_id: String,
    pty_id: String,
    endpoint_id: String,
    client_id: String,
    cursor: u64,
    pushed: u64,
    acked: u64,
    unacked: u64,
    parked: bool,
    park_count: u64,
    unpark_count: u64,
    throttled_cycles: u64,
    forced_drains: u64,
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    gap_from: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_start: Option<u64>,
    sent_bytes: u64,
    chunks: u64,
    send_failures: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    dead: Option<String>,
}

/// 全局搬运流注册表
static STREAMS: LazyLock<Mutex<HashMap<String, Arc<StreamHandle>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// 按 id 取流并做属主校验（不摘除）
fn get_owned(stream_id: &str, plugin_id: &str) -> Result<Arc<StreamHandle>, String> {
    let streams = lock(&STREAMS);
    match streams.get(stream_id) {
        Some(handle) if handle.owner == plugin_id => Ok(Arc::clone(handle)),
        Some(_) => Err(format!("not owner of pty stream: {stream_id}")),
        None => Err(format!("pty stream not found: {stream_id}")),
    }
}

// ==================== 原语 ====================

/// 把 PTY 环接到端点客户端，启动宿主侧搬运，返回流句柄
pub fn attach(
    ports: &Arc<dyn PtyStreamPorts>,
    plugin_id: &str,
    pty_id: &str,
    endpoint_id: &str,
    client_id: &str,
    config_json: &str,
) -> Result<String, String> {
    if !ports.check_permission(plugin_id, PERMISSION_PTY_IO, "host_pty_stream_attach") {
        return Err(format!("permission denied: {PERMISSION_PTY_IO}"));
    }
    let config = serde_json::from_str::<StreamConfig>(config_json)
        .map_err(|e| format!("invalid pty stream config: {e}"))?
        .validate()?;
    // 属主校验在注册表内：非本插件的句柄不回环
    let ring = registry::ring_of(pty_id, plugin_id)?;
    if !ports.client_attached(plugin_id, endpoint_id, client_id)? {
        return Err(format!("client not found in endpoint: {client_id}"));
    }

    let id = format!("{STREAM_PREFIX}{}", Uuid::new_v4());
    let from_offset = config.from_offset;
    let handle = Arc::new(StreamHandle {
        id: id.clone(),
        owner: plugin_id.to_string(),
        pty_id: pty_id.to_string(),
        endpoint_id: endpoint_id.to_string(),
        client_id: client_id.to_string(),
        config,
        ring,
        state: Mutex::new(StreamState::new(from_offset)),
        wake: tokio::sync::Notify::new(),
        done: Mutex::new(false),
        done_cv: Condvar::new(),
    });
    lock(&STREAMS).insert(id.clone(), Arc::clone(&handle));

    let ports = Arc::clone(ports);
    let task_ports = Arc::clone(&ports);
    let task_handle = Arc::clone(&handle);
    let task: BoxedTask = Box::pin(async move { pump(task_handle, task_ports).await });
    ports.spawn_task("pty-stream", task);
    Ok(id)
}

/// 客户端累计确认（环绝对偏移，换算在插件侧完成）
pub fn ack(stream_id: &str, plugin_id: &str, acked_offset: u64) -> Result<(), String> {
    let handle = get_owned(stream_id, plugin_id)?;
    let mut state = lock(&handle.state);
    // 单调 max：乱序 / 重放后的旧确认不得让水位回退；
    // 再夹到已推送量：确认超过 `pushed` 会让 `unacked` 恒为 0，等于永久关闭背压
    // （插件传错一个越界偏移就会失去流控，而它本可以用这个值保护自己）
    state.acked = state.acked.max(acked_offset).min(state.pushed);
    Ok(())
}

/// 状态快照（JSON）
pub fn status(stream_id: &str, plugin_id: &str) -> Result<String, String> {
    let handle = get_owned(stream_id, plugin_id)?;
    serde_json::to_string(&handle.status())
        .map_err(|e| format!("serialize pty stream status failed: {e}"))
}

/// 停止搬运并摘除句柄，返回最终状态（等待窗口内未退出时留 warn）
pub fn detach(stream_id: &str, plugin_id: &str) -> Result<String, String> {
    let handle = {
        let mut streams = lock(&STREAMS);
        match streams.get(stream_id) {
            Some(handle) if handle.owner == plugin_id => streams
                .remove(stream_id)
                .expect("entry existence checked above"),
            Some(_) => return Err(format!("not owner of pty stream: {stream_id}")),
            None => return Err(format!("pty stream not found: {stream_id}")),
        }
    };
    handle.stop();
    if !handle.wait_done(DETACH_WAIT) {
        tracing::warn!(
            stream_id = %stream_id,
            plugin_id = %plugin_id,
            "host-pty-stream: 搬运任务未在等待窗口内退出（可能仍有并发发货）"
        );
    }
    serde_json::to_string(&handle.status())
        .map_err(|e| format!("serialize pty stream status failed: {e}"))
}

/// 插件停用 / 系统关停：停掉该插件的全部搬运流（不等待，静默取消）
///
/// 返回摘除的流数。调用方已进入停用回收路径，此时客户端连接即将断开或已断开，
/// 没有必要再做收尾发送。
pub fn stop_streams_for_plugin(plugin_id: &str) -> usize {
    let handles: Vec<Arc<StreamHandle>> = {
        let mut streams = lock(&STREAMS);
        let ids: Vec<String> = streams
            .iter()
            .filter(|(_, handle)| handle.owner == plugin_id)
            .map(|(id, _)| id.clone())
            .collect();
        ids.iter().filter_map(|id| streams.remove(id)).collect()
    };
    let count = handles.len();
    for handle in handles {
        handle.stop();
    }
    count
}

/// 停掉全部搬运流（系统关停路径；不等待）
pub fn stop_all_streams() -> usize {
    let handles: Vec<Arc<StreamHandle>> = {
        let mut streams = lock(&STREAMS);
        let ids: Vec<String> = streams.keys().cloned().collect();
        ids.iter().filter_map(|id| streams.remove(id)).collect()
    };
    let count = handles.len();
    for handle in handles {
        handle.stop();
    }
    count
}

/// 在册搬运流数（诊断 / 测试）
pub fn live_stream_count() -> usize {
    lock(&STREAMS).len()
}

// ==================== 搬运循环 ====================

/// 搬运任务：读环 → 窗口裁决 → 发二进制帧
///
/// 不跨宿主调用持状态锁（发送在锁外），也不在锁内 sleep。
async fn pump(handle: Arc<StreamHandle>, ports: Arc<dyn PtyStreamPorts>) {
    let cfg = handle.config.clone();
    let poll = Duration::from_millis(cfg.poll_ms);
    let mut last_progress = std::time::Instant::now();
    loop {
        let cursor = {
            let mut state = lock(&handle.state);
            if state.stop || state.dead.is_some() {
                break;
            }
            if state.truncation.is_some() {
                // 截断后停住：等插件重锚（重新 attach）或 detach
                None
            } else {
                match state.gate(&cfg) {
                    Gate::Allow | Gate::AllowForced => Some(state.cursor),
                    Gate::Throttle => None,
                }
            }
        };
        let Some(cursor) = cursor else {
            handle.idle(poll).await;
            continue;
        };

        let fetched = {
            let ring = lock(&handle.ring);
            ring.fetch(cursor, cfg.chunk_bytes as usize)
        };
        if fetched.truncated {
            let block_start = fetched
                .next_offset
                .saturating_sub(fetched.data.len() as u64);
            lock(&handle.state).truncation = Some(Truncation {
                gap_from: cursor,
                block_start,
            });
            continue;
        }
        if fetched.data.is_empty() {
            if last_progress.elapsed() >= IDLE_LIVENESS && !registry::registered(&handle.pty_id) {
                lock(&handle.state).dead = Some(format!("pty handle gone: {}", handle.pty_id));
                break;
            }
            handle.idle(poll).await;
            continue;
        }

        match ports.send_binary(
            &handle.owner,
            &handle.endpoint_id,
            &handle.client_id,
            &fetched.data,
        ) {
            Ok(()) => {
                last_progress = std::time::Instant::now();
                let mut state = lock(&handle.state);
                state.cursor = fetched.next_offset;
                state.pushed = state.pushed.max(fetched.next_offset);
                state.sent_bytes += fetched.data.len() as u64;
                state.chunks += 1;
                state.send_failures = 0;
            }
            Err(error) => {
                let dead = {
                    let mut state = lock(&handle.state);
                    state.send_failures += 1;
                    if state.send_failures >= MAX_SEND_FAILURES {
                        state.dead = Some(error);
                        true
                    } else {
                        false
                    }
                };
                if dead {
                    break;
                }
                handle.idle(SEND_RETRY).await;
            }
        }
    }
    // 死流（连续发送失败）：搬运任务已退出，这条记录不会再产生任何投递。在这里
    // 摘除，避免坏插件对同一目标反复 attach 时把句柄与环引用无界累积；插件后续
    // `status` / `detach` 得到 `not found`，与「流已消失」同义——不伪造一份永远
    // 停在同一位置的静态快照。
    if lock(&handle.state).dead.is_some() {
        lock(&STREAMS).remove(&handle.id);
    }
    *lock(&handle.done) = true;
    handle.done_cv.notify_all();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_enters_park_at_high_water_and_leaves_below_low_water() {
        let cfg = StreamConfig {
            from_offset: 0,
            chunk_bytes: 16 * 1024,
            high_water_bytes: 128 * 1024,
            low_water_bytes: 64 * 1024,
            park_max_cycles: 4,
            poll_ms: DEFAULT_POLL_MS,
        };
        let mut state = StreamState::new(0);
        state.pushed = cfg.high_water_bytes;
        assert_eq!(state.gate(&cfg), Gate::Throttle, "达到上沿必须驻留");
        assert!(state.parked);
        assert_eq!(state.park_count, 1);

        // 驻留中未确认仍在低水位之上：继续抑制
        state.acked = cfg.low_water_bytes - 1;
        assert_eq!(state.gate(&cfg), Gate::Throttle);
        // 恰好等于下沿：仍未跌破（严格小于才解除）
        state.acked = cfg.low_water_bytes;
        assert_eq!(state.gate(&cfg), Gate::Throttle);
        // 跌破下沿：解除驻留
        state.acked = cfg.low_water_bytes + 1;
        assert_eq!(state.gate(&cfg), Gate::Allow);
        assert!(!state.parked);
        assert_eq!(state.unpark_count, 1);
    }

    #[test]
    fn gate_forces_one_round_after_park_max_cycles_without_ack_progress() {
        let cfg = StreamConfig {
            from_offset: 0,
            chunk_bytes: 16 * 1024,
            high_water_bytes: 128 * 1024,
            low_water_bytes: 64 * 1024,
            park_max_cycles: 4,
            poll_ms: DEFAULT_POLL_MS,
        };
        let mut state = StreamState::new(0);
        state.pushed = cfg.high_water_bytes;
        assert_eq!(state.gate(&cfg), Gate::Throttle);
        assert_eq!(state.gate(&cfg), Gate::Throttle);
        assert_eq!(state.gate(&cfg), Gate::Throttle);
        assert_eq!(state.gate(&cfg), Gate::Throttle);
        assert_eq!(
            state.gate(&cfg),
            Gate::AllowForced,
            "连续抑制超上限必须破例放行"
        );
        assert!(state.parked, "强制放行不解除驻留（抑制状态等 ack 回落）");
        assert_eq!(state.forced_drains, 1);
    }

    #[test]
    fn config_rejects_invalid_window_and_out_of_range_chunk() {
        let base = |json: &str| serde_json::from_str::<StreamConfig>(json);

        let err = base(r#"{"fromOffset":0,"chunkBytes":0}"#)
            .expect("形状合法")
            .validate()
            .expect_err("chunkBytes=0 必须拒绝");
        assert!(err.contains("chunkBytes"), "{err}");

        let err = base(r#"{"fromOffset":0,"highWaterBytes":1000,"lowWaterBytes":1000}"#)
            .expect("形状合法")
            .validate()
            .expect_err("下沿必须严格小于上沿");
        assert!(err.contains("lowWaterBytes"), "{err}");

        let err = base(r#"{"fromOffset":0,"pollMs":1}"#)
            .expect("形状合法")
            .validate()
            .expect_err("pollMs 过小必须拒绝");
        assert!(err.contains("pollMs"), "{err}");

        let err = base(r#"{"fromOffset":0,"unknownField":1}"#).expect_err("未知字段必须显性报错");
        assert!(err.to_string().contains("unknownField"), "{err}");
    }

    /// 搬运出口替身：记录每一帧；`spawn_task` 用测试 runtime 驱动
    struct FakePorts {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        runtime: tokio::runtime::Runtime,
    }

    impl PtyStreamPorts for FakePorts {
        fn check_permission(&self, _: &str, _: &str, _: &str) -> bool {
            true
        }

        fn client_attached(&self, _: &str, _: &str, _: &str) -> Result<bool, String> {
            Ok(true)
        }

        fn send_binary(&self, _: &str, _: &str, _: &str, data: &[u8]) -> Result<(), String> {
            lock(&self.sent).push(data.to_vec());
            Ok(())
        }

        fn spawn_task(&self, _: &'static str, task: BoxedTask) {
            self.runtime.spawn(task);
        }
    }

    fn wait_until(mut predicate: impl FnMut() -> bool, what: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !predicate() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn pump_transfers_ring_bytes_without_plugin_fetches() {
        let (sink, ring) = crate::PtyRingSink::paired(256 * 1024);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let ports: Arc<dyn PtyStreamPorts> = Arc::new(FakePorts {
            sent: Arc::clone(&sent),
            runtime: tokio::runtime::Runtime::new().expect("runtime"),
        });
        let handle = Arc::new(StreamHandle {
            id: "ptys-test".to_string(),
            owner: "pty-test.stream".to_string(),
            pty_id: "pty-test".to_string(),
            endpoint_id: "wse-test".to_string(),
            client_id: "c-test".to_string(),
            config: StreamConfig {
                from_offset: 0,
                chunk_bytes: 1024,
                high_water_bytes: 64 * 1024,
                low_water_bytes: 32 * 1024,
                park_max_cycles: 4,
                poll_ms: MIN_POLL_MS,
            },
            ring,
            state: Mutex::new(StreamState::new(0)),
            wake: tokio::sync::Notify::new(),
            done: Mutex::new(false),
            done_cv: Condvar::new(),
        });
        lock(&STREAMS).insert(handle.id.clone(), Arc::clone(&handle));
        let task_ports = Arc::clone(&ports);
        ports.spawn_task(
            "pty-stream-test",
            Box::pin({
                let handle = Arc::clone(&handle);
                async move { pump(handle, task_ports).await }
            }),
        );

        // 生产端落环（真实 sink 路径），搬运流应把字节原样发出
        let bytes = b"hello-pty-stream".to_vec();
        sink_runtime_block_on(&sink, &bytes);
        wait_until(
            || lock(&sent).iter().map(Vec::len).sum::<usize>() >= bytes.len(),
            "pump to deliver ring bytes",
        );
        assert_eq!(lock(&sent).concat(), bytes);

        let status = detach("ptys-test", "pty-test.stream").expect("detach");
        let parsed: serde_json::Value = serde_json::from_str(&status).expect("status json");
        assert_eq!(parsed["sentBytes"], bytes.len() as u64);
        assert_eq!(parsed["truncated"], false);
        assert_eq!(live_stream_count(), 0);
    }

    /// `PtyOutputSink::on_bytes` 是 async 接口：测试里用一次性 runtime 驱动落环
    fn sink_runtime_block_on(sink: &Arc<crate::PtyRingSink>, bytes: &[u8]) {
        use crate::PtyOutputSink;
        let runtime = tokio::runtime::Runtime::new().expect("sink runtime");
        runtime.block_on(sink.on_bytes(bytes.to_vec(), 0));
    }

    /// 无 `pty:io` 的插件不得建流（权限门在查句柄之前）
    struct DenyPorts;

    impl PtyStreamPorts for DenyPorts {
        fn check_permission(&self, _: &str, _: &str, _: &str) -> bool {
            false
        }
        fn client_attached(&self, _: &str, _: &str, _: &str) -> Result<bool, String> {
            Ok(true)
        }
        fn send_binary(&self, _: &str, _: &str, _: &str, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn spawn_task(&self, _: &'static str, _: BoxedTask) {}
    }

    #[test]
    fn attach_denies_without_pty_io() {
        let ports: Arc<dyn PtyStreamPorts> = Arc::new(DenyPorts);
        let err = attach(
            &ports,
            "pty-test.owner",
            "pty-test-handle",
            "wse-test",
            "c-test",
            r#"{"fromOffset":0}"#,
        )
        .expect_err("缺 pty:io 必须拒绝");
        assert!(err.contains("permission denied"), "{err}");
    }

    /// 未知流 / 非属主：确认 / 状态 / 停止都显性报错，不静默成功
    #[test]
    fn unknown_or_foreign_stream_is_rejected() {
        assert!(detach("ptys-missing", "pty-test.owner")
            .expect_err("未知流必须报错")
            .contains("not found"));
        assert!(ack("ptys-missing", "pty-test.owner", 1).is_err());
        assert!(status("ptys-missing", "pty-test.owner").is_err());
    }

    /// 端口未装配即取 ⇒ panic 点名（与 `PtyPorts` 同口径）
    #[test]
    #[should_panic(expected = "pty stream ports are not installed")]
    fn stream_ports_panic_when_host_never_installed() {
        let empty = std::sync::OnceLock::new();
        let _ = crate::plugin_binding::ports::stream_ports_from(&empty);
    }
}
