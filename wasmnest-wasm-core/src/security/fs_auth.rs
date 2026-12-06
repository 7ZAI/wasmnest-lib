//! 文件系统访问校验器
//!
//! ## 判定顺序（授权策略增强后）
//!
//! 0. **硬拒绝记录**（`plugin_auth_records` 中 `effect='deny'` 命中目标）：直接拒绝，
//!    不弹窗、不看任何放行层——用户显式撤销/拒绝过的目标优先于一切放行路径；
//! 1. **第一方集成目录预授权**（[`FIRST_PARTY_TRUSTED_DIRS`]）：只对具名第一方插件、
//!    只在其归属清单点名的目录段内免弹窗——不是「白名单插件任意路径放行」，
//!    也不是「路径里出现 `.claude/` 就放行」。**它排在策略之前**：档位管不着这批
//!    内置免询问项（否则该表存在的唯一理由就被「总是询问」架空了）；
//! 2. **策略档位**（[`super::strategy::StrategyStep`]，判定时实时读取）：
//!    「总是询问」在此**跳过**下面两条 allow 记录（含旧记录回退）直接进询问；
//!    「默认」继续往下；「始终允许」免询问直接放行，并以 `source='always_allow'`
//!    落账（免询问也要在
//!    管理界面可见，否则最高风险档上会出现不可见空洞）；
//! 3. **授权记录命中**（同表 `effect='allow'`）：目标命中且**操作集覆盖**本次操作才放行；
//! 4. **旧版扁平前缀回退**（`plugin_storage.fs_granted_paths`，**只读**）：存量用户的
//!    既有目录授权继续生效（视作读写都授权）。
//! 5. **弹窗授权**（前面都未命中；无头上下文没有弹窗通道 → 保守拒绝）。
//!    应答三态见 [`FsDecision`]：「总是询问」档不提供「记住」（该档不读记录，
//!    落一条永远不会被读到的记录只会造成两处口径）。
//!
//! ## resolve 规则
//!
//! 只有「记录 + 旧记录」两级**都有确定性结论**时才可能免弹窗，规则是：
//!
//! 1. 取 `effect='allow'` 且 target 是本次规范化路径**祖先或自身**的全部记录；
//! 2. 集合非空 ⇒ **完全由新表说了算**：任一行覆盖本次操作 → 放行；否则不放行，
//!    且**不再回退旧记录**（用户显式管理过的子树，旧记录对它是作废的）；
//! 3. 集合为空 ⇒ 回退旧记录：命中任一前缀 → 放行（视作 read + write，与旧版逐字一致）。
//!
//! **操作维度**（[`FsOps`]）：授权记录带生效操作集，读与写不再互相隐含。授权「读」
//! 某目录后，插件写该目录会**再问一次**（写操作不能靠读授权隐含放行）；旧记录没有
//! 操作维度，按读写都授权处理，存量用户零感知。
//!
//! 每条判定都在日志里点明**命中的是哪一层**（`layer = ...`），排障时不必靠猜：
//! 免弹窗来源不唯一（清单 / 策略自动放行 / 记录 / 旧记录 / 用户刚同意），
//! 无层号日志就无法回答「为什么这次没弹框」。
//!
//! ## 为什么第一层不再是「全局路径白名单」
//!
//! 旧实现按 `.claude/` **子串**匹配，对**所有**带 `fs:read` 的插件生效：任意位置的
//! 同名目录段（`/tmp/attacker-controlled/.claude/x`）都免弹窗，等于把「访问未授权
//! 目录按需弹窗」的兜底架空；而它的真实消费者只有两个第一方插件（agent-hub 分发
//! 技能到 `~/.claude/skills`、bedcode 写项目集成目录）。改造后：
//! 第三方 `fs:read` 插件读 `~/.claude/**` 必须过弹窗（红测断言），第一方按归属清单免弹窗。
//!
//! ## 不在本校验器里的事
//!
//! 任务单元（core-task 池线程）**不得触发弹窗**——判据由调用侧走 [`FsAuthChecker::is_granted`]，
//! 未授权直接 fail-visible 拒绝（见宿主侧 task 域实现）。
//!
//! ## 内容 URI（Android SAF）不属于本校验器的判据面
//!
//! 移动端系统选择器交回的是 `content://…/tree/<docId>` 树 URI，不是文件路径：
//! 它无法规范化、也不能按路径前缀比较。它的操作权由 Android 侧持久 URI 授权
//! （`takePersistableUriPermission`，用户选择时即落）与 `ContentResolver` 兜底，
//! 本校验器只认形状（[`is_content_uri`]）：
//!
//! - **批量预授权 / 选择器结果**（[`FsAuthChecker::check_batch`] /
//!   [`FsAuthChecker::authorize_picked`]）：内容 URI **静默放行**——它本来就是
//!   「用户已通过系统 UI 授权的目标」，再按路径判一遍只会把用户刚选的目录报成
//!   「未授权」（2026-11-06 移动端 file-transfer 添加共享目录的实际故障）；
//! - **单路径读写校验**（[`FsAuthChecker::check`] / [`FsAuthChecker::is_granted`]）：
//!   内容 URI **显性拒绝**——`host-fs` 原语的落盘是真实路径 IO，喂它 URI 只会失败；
//!   SAF 目标必须走宿主 SAF 原语（`ContentResolver` 自己会做访问检查）。
//!
//! 只有 `content://` 开这道分支：`file://` / `http://` 等其它 scheme 仍按普通路径
//! 走进规范化（并失败），不得借它绕开路径授权。

use crate::security::auth_policy::{
    AuthPolicyStore, AuthRecordSource, AuthResource, AuthStrategy, GrantOutcome, AUTH_EFFECT_ALLOW,
    AUTH_EFFECT_DENY,
};
use crate::security::strategy::{self, StrategyStep, Tier};
use crate::storage::PluginStorage;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tauri::Emitter;
use tokio::sync::{oneshot, Mutex};

/// 弹窗授权请求的等待上限（无应答即拒——fail-safe 默认）
///
/// 生产值固定 30s；测试可经 [`FsAuthChecker::with_prompt_timeout`] 调小，
/// 否则「超时不落账」这条契约要等 30 秒才验得到。
const PROMPT_TIMEOUT: Duration = Duration::from_secs(30);

/// 命中的授权层（日志与拒绝文案用它说明判据来源）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsGrantLayer {
    /// 第一方集成目录预授权（按插件 id 归属）
    FirstPartyDir,
    /// 「始终允许」档的免询问放行（记录已按 `source='always_allow'` 落账）
    AlwaysAllow,
    /// 授权记录命中（`plugin_auth_records` 的 allow 且操作集覆盖本次操作）
    RecordGrant,
    /// 旧版扁平前缀回退（`fs_granted_paths`，只读；视作读写都授权）
    LegacyGrant,
}

impl FsGrantLayer {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FirstPartyDir => "first-party-dir",
            Self::AlwaysAllow => "always-allow",
            Self::RecordGrant => "record-grant",
            Self::LegacyGrant => "legacy-grant",
        }
    }
}

/// 第一方免弹窗目录的形态
///
/// **纯净性收口（P0-2）**：本类型是判定语义（机制）留在本 crate；
/// **产品清单不在本 crate**——`FIRST_PARTY_TRUSTED_DIRS` 常量已删除，清单由
/// 宿主 lib 装配时经 `FsAuthChecker::new` 注入（`Vec<(&'static str, Vec<TrustedDir>)>`），
/// 空表 = 无免弹窗项（无头 / 测试 / 未装配宿主语义逐字不变）。
#[derive(Debug, Clone, Copy)]
pub enum TrustedDir {
    /// 家目录下的相对前缀（`~/.agents/skills` 这类宿主已知位置）
    Home(&'static str),
    /// 任意项目根下的同名**目录段**（agent CLI 的项目级配置目录约定：
    /// `<project>/.claude` / `.codex` / `.pi` / `.opencode`）。
    /// 按路径段全等匹配，因此 `.claudex/` 与 `/x.claude` 都不命中——旧实现用
    /// `contains(".claude/")` 子串，相邻名字也能命中。
    ProjectSegment(&'static str),
}

/// 第一方免弹窗项的**只读投影**（授权管理界面的读模型用）
///
/// 判定语义只有本模块一处真源（[`first_party_dir_matches_with_home`]）；这里仅把
/// 清单翻译成可展示形状，使这批「内置免询问」在授权管理界面可见——不导出就等于
/// 用户看不见的特权（「必须配套」的口径）。
///
/// 展示文案不在此处拼：`kind` + `value` 交前端按 locale 组合（用户可见
/// 文案一律走 i18n，宿主 Rust 不产出面向用户的中文串）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirstPartyDirEntry {
    /// 归属应用（该特权只对它成立）
    pub plugin_id: &'static str,
    /// 匹配形态：`home`（家目录下前缀）/ `project-segment`（任意项目下的目录段）
    pub kind: &'static str,
    /// 清单里的原始值：`~/.agents` 的 `".agents"`、项目段 `".claude"`
    pub value: &'static str,
}

/// 文件操作类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsOp {
    Read,
    Write,
}

impl FsOp {
    /// 库值 / wire 值（`plugin_auth_records.ops` 元素、弹窗 payload 的 operation）
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

impl std::fmt::Display for FsOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 文件操作**集**（授权记录的操作集 / 一次请求所需的能力集）
///
/// 授权与判定都按集合比较，而不是单值：一次「目录授权」可以同时要读与写
/// （插件自报数据目录、系统选择器结果），进度只按集合覆盖关系判断——
/// 「所需能力 ⊆ 已授权操作集」才放行。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FsOps(u8);

impl FsOps {
    pub const READ: Self = Self(0b01);
    pub const WRITE: Self = Self(0b10);
    /// 读 + 写（旧记录回退、选择器结果、插件自报数据目录的口径）
    pub const READ_WRITE: Self = Self(0b11);

    /// 单操作集合
    pub const fn single(op: FsOp) -> Self {
        match op {
            FsOp::Read => Self::READ,
            FsOp::Write => Self::WRITE,
        }
    }

    /// 是否包含某个操作
    pub const fn contains(self, op: FsOp) -> bool {
        self.0 & Self::single(op).0 != 0
    }

    /// 是否覆盖所需能力集（`needed ⊆ self`）
    pub const fn covers(self, needed: Self) -> bool {
        needed.0 & !self.0 == 0
    }

    /// 与另一集合合并（落账时同一目标的操作集取并集）
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// 落库形态（`plugin_auth_records.ops` 的 JSON 数组元素，顺序固定 read → write）
    pub fn to_wire(self) -> Vec<String> {
        let mut out = Vec::new();
        if self.contains(FsOp::Read) {
            out.push(FsOp::Read.as_str().to_string());
        }
        if self.contains(FsOp::Write) {
            out.push(FsOp::Write.as_str().to_string());
        }
        out
    }

    /// 从库值解析（未知元素忽略；空结果 = 没有生效操作）
    pub fn from_wire(ops: &[String]) -> Self {
        let mut set = Self::default();
        for op in ops {
            match op.as_str() {
                "read" => set = set.union(Self::READ),
                "write" => set = set.union(Self::WRITE),
                // 未知操作不进集合：宁可判定为「未覆盖」（→ 继续询问），
                // 也不能把不认识的字符串当成某个已授权能力
                _ => {}
            }
        }
        set
    }

    /// 日志 / 弹窗 payload 用的展示值：`read` / `write` / `read+write`
    pub fn as_wire_str(self) -> &'static str {
        match self.0 {
            0b01 => "read",
            0b10 => "write",
            _ => "read+write",
        }
    }
}

/// 「记住授权」时的落账粒度（`respond(remember = true)` 持久化什么）
///
/// 两种来源的用户心智不同，落账粒度也就不同：
/// - [`Exact`](Self::Exact)：插件**直接请求访问**某个路径（`check` /
///   `check_batch` / WASI 预打开）——用户是对那个路径点头，粒度就等于它；
/// - [`Directory`](Self::Directory)：**系统文件选择器**的结果（`host-platform`
///   的 `pick-*`）——用户表达的是「这个目录里的东西可以用」；若只落账到单个文件，
///   同目录下换个文件再选就会重新弹框（一次选 N 个文件 → N 次弹窗）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantScope {
    /// 精确：目录 → 目录本身；文件 → 文件本身（`save_granted_path` 的既有规则）
    Exact,
    /// 目录：目录 → 自身；文件 → 所在父目录
    Directory,
}

impl GrantScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Directory => "directory",
        }
    }
}

/// 弹窗请求的来源（弹窗文案用它说清「谁在要这个目录」）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOrigin {
    /// 插件直接请求文件访问（既有全部调用方）
    Fs,
    /// 用户刚在**系统文件选择器**里选中这些路径（`host-platform.pick-*`）
    Picker,
}

impl AuthOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fs => "fs",
            Self::Picker => "picker",
        }
    }
}

/// 授权询问的应答决定（固定四态，wire 值即命令参数）
///
/// 「允许本次 / 拒绝 / 以后都拒绝」三个按钮 + 「默认」档的「记住」勾选，组合起来
/// 正好落在这四个决定上。写成枚举而不是两个布尔：`allowed + remember` 的双布尔
/// 形态表达不了「以后都拒绝」，而给布尔再加一个只会让组合里出现非法态
/// （拒绝 + 记住 与 拒绝 + 不记住 的差别只有宿主知道）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsDecision {
    /// 允许本次：一次性放行，**不落账**
    AllowOnce,
    /// 允许并记住（「默认」档的「记住」勾选）→ 落 allow 记录（操作集 = 本次请求）
    AllowRemember,
    /// 拒绝：不落账（下次访问会重新询问）
    Deny,
    /// 以后都拒绝 → 落 `effect='deny'` 记录（该目标与其子树后续被直接拒绝）
    DenyAlways,
}

impl FsDecision {
    /// wire 值（`plugin_fs_auth_respond` 的 `decision` 参数）
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowOnce => "allow_once",
            Self::AllowRemember => "allow_remember",
            Self::Deny => "deny",
            Self::DenyAlways => "deny_always",
        }
    }

    /// 解析 wire 值；未知值返回 `None`（调用方显性报错，**不兜底成放行**）
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow_once" => Some(Self::AllowOnce),
            "allow_remember" => Some(Self::AllowRemember),
            "deny" => Some(Self::Deny),
            "deny_always" => Some(Self::DenyAlways),
            _ => None,
        }
    }

    /// 本次是否放行（落账细节在 [`FsAuthChecker::respond`]，与放行方向无关）
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::AllowOnce | Self::AllowRemember)
    }
}

/// 弹窗事件投递口（生产 = `AppHandle.emit`；同模块测试 = 捕获闭包）
///
/// 抽成注入点而不是在测试里硬塞 `AppHandle`：tao 事件循环不允许在测试线程建
/// `AppHandle`，而「弹窗按弹出时档位渲染 / 应答落账 / 超时不落账」这些契约必须
/// 在**真实判定链**上验证（只测纯函数的教训：落账粒度一类的契约必须在同一条链上验）。
/// `None` = 无头上下文 ⇒ 询问层不可用 ⇒ 拒绝。
pub type PromptEmitter = Arc<dyn Fn(&str, serde_json::Value) -> Result<(), String> + Send + Sync>;

/// 待处理的授权请求
struct PendingRequest {
    /// 请求 ID（UUID）
    request_id: String,
    /// 请求授权的插件 ID
    plugin_id: String,
    /// 请求授权的文件路径（单路径请求为单元素；批量请求含全部未授权路径）
    paths: Vec<String>,
    /// 本次请求的操作集（「记住」时按它落账到授权记录）
    ops: FsOps,
    /// 「记住」时的落账粒度
    grant_scope: GrantScope,
    /// 请求来源（弹窗文案）
    origin: AuthOrigin,
    /// **弹出时**的策略档位（决定弹窗给不给「记住」、应答怎么落账）
    ///
    /// 在弹窗弹出时固定下来：等待应答期间用户改了档位，这个弹窗
    /// 仍按旧口径走完——半途改口径会让「用户看到的按钮」与「实际落账」不一致。
    strategy: AuthStrategy,
    /// 回复通道
    reply_tx: oneshot::Sender<bool>,
}

impl PendingRequest {
    /// 本弹窗是否提供「记住」（= 该弹窗弹出时的档位是否会读授权记录）
    ///
    /// 「总是询问」档跳过记录 ⇒ 落账写了也没人读 ⇒ 弹窗不提供「记住」
    ///，应答侧据此把越界的 `allow_remember` 降级为一次性放行。
    fn offers_remember(&self) -> bool {
        StrategyStep::of(self.strategy).reads_allow_records()
    }
}

/// 免弹窗判定的完整结论（`check` / `check_batch` / `is_granted` 三条入口的单点）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoDialogDecision {
    /// 硬拒绝记录命中：直接拒绝，**不弹窗**（用户已说过「不要再放行」）
    Denied,
    /// 命中某个放行层
    Allowed(FsGrantLayer),
    /// 未命中：需要弹窗（无弹窗通道的上下文按拒绝处理）
    ///
    /// 带上弹出时的档位：询问层要按它决定给不给「记住」、应答怎么落账。
    Ask(AuthStrategy),
}

/// 记录层信号（一次读库算出，避免判定链里两次查表）
#[derive(Debug, Clone, Copy, Default)]
struct RecordSignals {
    /// 命中了 effect='deny' 的记录
    deny_hit: bool,
    /// 命中的 allow 记录的操作集并集；`None` = 没有任何 allow 记录命中
    allow_ops: Option<FsOps>,
}

/// 文件系统访问校验器
pub struct FsAuthChecker {
    /// 插件存储（**只读**旧版扁平授权前缀；新授权一律进授权记录表）
    storage: Arc<PluginStorage>,
    /// 授权策略与授权记录真源（判定实时读取，不缓存）
    auth_records: AuthPolicyStore,
    /// 待处理的弹窗授权请求
    pending_requests: Arc<Mutex<Vec<PendingRequest>>>,
    /// 弹窗事件投递口（`None` = 无头上下文：询问层不可用，未覆盖目标直接拒绝）
    emit: Option<PromptEmitter>,
    /// 弹窗等待上限（生产 [`PROMPT_TIMEOUT`]；测试可调小以验证超时语义）
    prompt_timeout: Duration,
    /// 第一方免弹窗归属清单（**宿主注入**：产品数据出厂 lib，
    /// 判定逻辑留本 crate）。空表 = 无免弹窗项——无头 / 测试 / 未装配宿主
    /// 语义逐字不变（无豁免表 = 无免弹窗项）。
    first_party_dirs: Vec<(&'static str, Vec<TrustedDir>)>,
}

impl FsAuthChecker {
    /// 创建文件访问校验器
    ///
    /// `app_handle` 为 None 时（无头/测试上下文）弹窗授权层不可用，直接拒绝。
    /// 授权记录真源由插件存储持有的同一数据库句柄构造（不额外传参，避免 20+ 处
    /// 构造点全部改签名）。
    ///
    /// `first_party_dirs`：第一方免弹窗归属清单（[`TrustedDir`] 形态），由**宿主
    /// lib 装配时注入**（`src-tauri/src/first_party_dirs.rs`）；传空表 = 无免弹窗项。
    pub fn new(
        storage: Arc<PluginStorage>,
        app_handle: Option<Arc<tauri::AppHandle>>,
        first_party_dirs: Vec<(&'static str, Vec<TrustedDir>)>,
    ) -> Self {
        let emit = app_handle.map(|handle| {
            let handle = handle.clone();
            Arc::new(move |event: &str, payload: serde_json::Value| {
                handle.emit(event, payload).map_err(|e| e.to_string())
            }) as PromptEmitter
        });
        Self::assemble(storage, emit, first_party_dirs)
    }

    fn assemble(
        storage: Arc<PluginStorage>,
        emit: Option<PromptEmitter>,
        first_party_dirs: Vec<(&'static str, Vec<TrustedDir>)>,
    ) -> Self {
        let auth_records = AuthPolicyStore::new(storage.db());
        Self {
            storage,
            auth_records,
            pending_requests: Arc::new(Mutex::new(Vec::new())),
            emit,
            prompt_timeout: PROMPT_TIMEOUT,
            first_party_dirs,
        }
    }

    /// **测试专用**：以显式事件投递口装配（捕获弹窗 payload、触发超时路径）
    #[cfg(test)]
    pub(crate) fn with_emitter(
        storage: Arc<PluginStorage>,
        emit: Option<PromptEmitter>,
        first_party_dirs: Vec<(&'static str, Vec<TrustedDir>)>,
    ) -> Self {
        Self::assemble(storage, emit, first_party_dirs)
    }

    /// **测试专用**：调小弹窗等待上限（「超时按拒绝且不落任何记录」契约的验证口）
    ///
    /// `#[cfg(test)]`：生产不允许放宽 / 收紧这个上限——它是 fail-safe 的时限，
    /// 不是可配置项（可配置就等于允许把「无应答即拒」拖成无限期等待）。
    #[cfg(test)]
    pub(crate) fn with_prompt_timeout(mut self, timeout: Duration) -> Self {
        self.prompt_timeout = timeout;
        self
    }

    /// 注入 core-monitor 句柄（授权记录容量丢弃计数；两阶段初始化）
    ///
    /// 与 `SecurityFramework::set_monitor` / `MessageBus::set_monitor` 同一形态：
    /// core-monitor 生于 `WasmRuntime`，晚于校验器构造。计数落在授权真源的落账点
    /// （`AuthPolicyStore::grant`），这里只做转交。
    pub fn set_monitor(&self, monitor: Arc<crate::monitor::MetricsRegistry>) {
        self.auth_records.set_monitor(monitor);
    }

    /// 校验文件访问权限
    ///
    /// 判定顺序：硬拒绝记录 → 免弹窗层（第一方 / 记录 / 旧记录）→ 弹窗。
    /// 返回 true 表示允许访问，false 表示拒绝。
    pub async fn check(&self, plugin_id: &str, path: &str, operation: FsOp) -> bool {
        // 内容 URI 不走本校验器（判据见 [`is_content_uri`]）：放行它等于凭宿主
        // picker 交回的一条 URI 就给 `host-fs` 原语开门，而 `host-fs` 的读 / 写
        // 是真实路径 IO，喂它 `content://` 只会失败。显性拒绝比「规范化失败」
        // 更能说明调用方用错了原语。
        if is_content_uri(path) {
            tracing::warn!(
                plugin_id = %plugin_id,
                path = %path,
                "fs_auth: content uri passed to the path-based fs check; \
                 SAF targets must be accessed through the host SAF primitives"
            );
            return false;
        }
        let canonical = match Self::canonicalize_path(path) {
            Some(p) => p,
            None => {
                tracing::warn!(
                    plugin_id = %plugin_id,
                    path = %path,
                    "fs_auth: path canonicalization failed"
                );
                return false;
            }
        };

        match self
            .decide_without_dialog(plugin_id, &canonical, FsOps::single(operation))
            .await
        {
            NoDialogDecision::Denied => {
                tracing::info!(
                    plugin_id = %plugin_id,
                    path = %path,
                    operation = operation.as_str(),
                    "fs_auth: denied by explicit deny record"
                );
                false
            }
            // 免弹窗放行是每次文件读写的默认路径（第一方目录 / 授权记录 / 旧记录），
            // 逐次打日志即风暴：agent-hub 一次用量全盘扫描就是「一个文件一行」，
            // 实测单分钟刷 1121 行。放行本身由 core-monitor 的授权决策计数承担，
            // 真正需要留痕的拒绝 / 弹窗 / 规范化失败路径在各自分支单独记录。
            NoDialogDecision::Allowed(_) => true,
            // 最后一层：弹窗授权（前面都未命中才走到这里）。
            // 传**规范路径**：弹窗展示与落账必须是同一个目标（用户同意的是
            // 这个确切路径，不是插件可写的原始串——原串里的符号链接可被
            // 换成别处，见 2026-11-09 审核 2.3）。
            NoDialogDecision::Ask(strategy) => {
                let canonical = canonical.to_string_lossy().into_owned();
                self.request_user_auth(plugin_id, &canonical, FsOps::single(operation), strategy)
                    .await
            }
        }
    }

    /// 免弹窗判定单点（顺序 = 模块文档的判定顺序）
    ///
    /// 三条入口（`check` / `check_batch` / `is_granted`）必须拿到**逐字相同**的结论，
    /// 否则「无弹窗面」（WASI 预打开 / 任务单元）与「弹窗面」会给出两套答案
    /// （同一目录一边可写一边被拒）。`needed` 是本次要用的能力集：记录必须覆盖它。
    async fn decide_without_dialog(
        &self,
        plugin_id: &str,
        canonical: &Path,
        needed: FsOps,
    ) -> NoDialogDecision {
        let signals = self.record_signals(plugin_id, canonical).await;
        // 0. 硬拒绝记录优先于一切放行路径（含第一方免询问目录与策略档位）：
        //    「总是询问」跳过的**只是** allow 记录，用户已说过的「以后都拒绝」
        //    仍在这里拦住——否则同一条硬拒绝会每次访问都重新弹窗
        if signals.deny_hit {
            return NoDialogDecision::Denied;
        }
        // 1. 第一方集成目录（清单归属；撤销它只能靠 deny 记录）。
        //    排在策略之前：档位管不着这批内置免询问项，
        //    否则「弹窗把一次技能同步拆成 N 次点击」的老问题会回来
        if self.first_party_dir_matches(plugin_id, canonical) {
            return NoDialogDecision::Allowed(FsGrantLayer::FirstPartyDir);
        }
        // 2. 策略档位（判定时实时读取，不缓存、不做激活期快照）
        let step = match strategy::evaluate(&self.auth_records, plugin_id, AuthResource::Fs).await {
            Ok(step) => step,
            Err(e) => {
                // 读不出来按「询问」处理（fail-safe 方向）：策略读失败时记录大概率
                // 也读不出来，放行方向才是危险的；档位按默认档兜底，与
                // `AuthStrategy::parse` 的未知值口径一致
                tracing::error!(
                    plugin_id = %plugin_id,
                    error = %e,
                    "fs_auth: 策略档位读取失败，本次判定按询问处理"
                );
                return NoDialogDecision::Ask(AuthStrategy::Default);
            }
        };
        match step.tier() {
            // 「总是询问」：跳过全部 allow 记录（含旧记录回退），直接进询问
            Tier::Ask => {
                tracing::debug!(
                    plugin_id = %plugin_id,
                    path = %canonical.display(),
                    step = step.as_str(),
                    "fs_auth: 总是询问档，跳过授权记录"
                );
                return NoDialogDecision::Ask(AuthStrategy::AlwaysAsk);
            }
            // 「始终允许」：免询问放行 + 以 `source='always_allow'` 落账。
            // 它**不读**已有 allow 记录，因此记录覆盖与否都在
            // 这里直接放行；落账让「免询问自动放行」在管理界面可见。
            // 硬闸门（deny 记录 / 路径规范化 / manifest 声明 / 配额）全在本步之前或
            // 之外，档位管不着。
            Tier::AutoAllow => {
                // 审计义务随档位携带（S-11）：类型上防止「match 后什么都不做」——
                // 删除落账会让本断言（debug 测试构建）与行为测试同时转红
                debug_assert!(
                    step.must_land_auto_allow(),
                    "AutoAllow 档位字段丢失审计义务（S-11）"
                );
                self.land_auto_allow(plugin_id, canonical, needed).await;
                return NoDialogDecision::Allowed(FsGrantLayer::AlwaysAllow);
            }
            Tier::ConsultRecords => {}
        }
        match signals.allow_ops {
            // 3. 授权记录命中且操作集覆盖本次能力 → 放行
            Some(ops) if ops.covers(needed) => NoDialogDecision::Allowed(FsGrantLayer::RecordGrant),
            // 3'. 授权记录命中但操作集不含本次所需 → 该子树由用户显式管理过，
            //     旧记录对它**作废**（短路条件），进询问
            Some(_) => NoDialogDecision::Ask(AuthStrategy::Default),
            // 4. 没有任何 allow 记录命中 → 回退旧版扁平前缀（视作读写都授权）
            None => {
                if self.legacy_prefix_matches(plugin_id, canonical).await {
                    NoDialogDecision::Allowed(FsGrantLayer::LegacyGrant)
                } else {
                    NoDialogDecision::Ask(AuthStrategy::Default)
                }
            }
        }
    }

    /// 读一次授权记录，算出 deny 命中与 allow 操作集并集
    ///
    /// 前缀匹配用 `Path::strip_prefix`（组件边界）：`.wasmnest` 不会吃掉 `.wasmnest-other`。
    /// 真源读失败**不降级放行**：按「未命中」处理并显性记错（拍成放行会把安全闸门变成
    /// 「数据库一坏就全放行」）。
    async fn record_signals(&self, plugin_id: &str, canonical: &Path) -> RecordSignals {
        let rows = match self
            .auth_records
            .records_for_match(plugin_id, AuthResource::Fs)
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                tracing::error!(
                    plugin_id = %plugin_id,
                    error = %e,
                    "fs_auth: 授权记录读取失败，本次判定按未命中处理"
                );
                return RecordSignals::default();
            }
        };

        let mut signals = RecordSignals::default();
        for row in &rows {
            // 记录里的目标在落账时已经过 `grant_target` 规范化，且本
            // 判定入口的 `canonical` 也已规范化 ⇒ 直接组件边界比较。旧实现对每行
            // 目标重新 canonicalize（逐组件 syscall），「始终允许」档按访问路径持续
            // 落账后记录数只增不减（上限 500），一次 fs.read 能打出上百次系统调用
            // （2026-11-09 审核 3.3）。换链防护移到落账 / 应答两侧。
            if canonical.strip_prefix(Path::new(&row.target)).is_err() {
                continue;
            }
            if row.effect == AUTH_EFFECT_DENY {
                signals.deny_hit = true;
            } else if row.effect == AUTH_EFFECT_ALLOW {
                let ops = FsOps::from_wire(&row.ops);
                signals.allow_ops = Some(signals.allow_ops.unwrap_or_default().union(ops));
            }
        }
        signals
    }

    /// 第一方集成目录判定（见 [`first_party_dir_matches_with_home`]）
    fn first_party_dir_matches(&self, plugin_id: &str, canonical: &Path) -> bool {
        first_party_dir_matches_with_home(
            &self.first_party_dirs,
            plugin_id,
            canonical,
            dirs::home_dir().as_deref(),
        )
    }

    /// 第一方免弹窗项的**只读投影**（授权管理界面的读模型；数据源 = 宿主注入表）
    ///
    /// 判定语义只有本模块一处真源（[`first_party_dir_matches_with_home`]）；这里仅把
    /// 清单翻译成可展示形状，使这批「内置免询问」在授权管理界面可见——不导出就等于
    /// 用户看不见的特权（「必须配套」的口径）。空表（未装配）→ 空投影。
    pub fn first_party_trusted_dirs(&self) -> Vec<FirstPartyDirEntry> {
        self.first_party_dirs
            .iter()
            .flat_map(|(plugin_id, dirs)| {
                dirs.iter().map(move |dir| match dir {
                    TrustedDir::Home(rel) => FirstPartyDirEntry {
                        plugin_id,
                        kind: "home",
                        value: rel,
                    },
                    TrustedDir::ProjectSegment(seg) => FirstPartyDirEntry {
                        plugin_id,
                        kind: "project-segment",
                        value: seg,
                    },
                })
            })
            .collect()
    }

    /// 测试访问器：授权记录真源（用例要驱动撤销 / 断言落账行；生产只经判定链读写）
    #[cfg(test)]
    pub(crate) fn auth_records(&self) -> &AuthPolicyStore {
        &self.auth_records
    }

    /// 处理用户授权回复（由前端 Tauri command 调用；决定三态见 [`FsDecision`]）
    ///
    /// - `allow_once`：一次性放行，**不落账**；
    /// - `allow_remember`：放行 + 按本次请求的操作集落 allow 记录（仅当该弹窗
    ///   弹出时的档位会读记录，见 [`PendingRequest::offers_remember`]）；
    /// - `deny`：拒绝，不落账（下次访问重新询问）；
    /// - `deny_always`：拒绝 + 落 `effect='deny'` 记录（该目标与其子树后续被直接拒绝）。
    ///
    /// 超时走的是另一条路（[`PROMPT_TIMEOUT`]）：按拒绝且**不落任何记录**——
    /// 超时不是用户的表态，不能替用户记下「以后都拒绝」。
    pub async fn respond(&self, request_id: &str, decision: FsDecision) {
        // 先把请求从队列里取出来（持锁只做定位），再在锁外落账：
        // 落账要 await 数据库，持锁 await 会把整个弹窗队列堵住
        let request = {
            let mut pending = self.pending_requests.lock().await;
            pending
                .iter()
                .position(|r| r.request_id == request_id)
                .map(|idx| pending.remove(idx))
        };
        let Some(request) = request else {
            tracing::warn!(request_id = %request_id, "fs_auth: respond for unknown request");
            return;
        };

        // 弹窗期间换链防护（2026-11-09 审核 2.3）：请求里的路径是**判定时已规范化**
        // 的目标；应答时重新解析一次，结果变了就是中间有人把某段换成了链接
        // （插件可写位置 / 插件自己的目录）。此时既不落账也不放行：用户点的是
        // 原来那个目标，把它落到新目标等于静默扩大授权（同模块 approval.rs
        // 用内容哈希防的正是同一类「在位替换」）。
        if !Self::request_paths_still_resolve(&request) {
            tracing::warn!(
                plugin_id = %request.plugin_id,
                request_id = %request_id,
                paths = ?request.paths,
                "fs_auth: authorization target changed while the prompt was open; denying"
            );
            let _ = request.reply_tx.send(false);
            return;
        }

        // 「记住」只在弹出时档位会读记录的前提下才落账。等待应答期间档位可能已被
        // 改成「总是询问」，但那不影响**这个**弹窗的口径（已等待应答的
        // 弹窗按弹出时的旧策略走完）。越界的 `allow_remember`（该弹窗根本没给
        // 「记住」按钮）降级为一次性放行并留痕：放行方向与用户意图一致，只是不落
        // 一条此后没人读的记录。
        let remember = decision == FsDecision::AllowRemember && request.offers_remember();
        if decision == FsDecision::AllowRemember && !request.offers_remember() {
            tracing::warn!(
                plugin_id = %request.plugin_id,
                request_id = %request_id,
                strategy = request.strategy.as_str(),
                "fs_auth: 该弹窗未提供「记住」，本次允许按一次性放行处理"
            );
        }
        if remember {
            self.land_allow_records(&request).await;
        }
        if decision == FsDecision::DenyAlways {
            self.land_deny_records(&request).await;
        }
        let _ = request.reply_tx.send(decision.is_allow());
    }

    /// 应答时复核：待授权路径仍解析到判定时那个目标
    ///
    /// `PendingRequest.paths` 自 2026-11-09 起只装**规范路径**（`check` /
    /// `check_batch_scoped` 入队前已 canonicalize）。这里再 canonicalize 一次：
    /// 同一字符串若在弹窗期间被换链，结果就会变——发现即拒绝（fail-closed）。
    fn request_paths_still_resolve(request: &PendingRequest) -> bool {
        request.paths.iter().all(|path| {
            if is_content_uri(path) {
                return true;
            }
            match Self::canonicalize_path(path) {
                Some(canonical) => canonical.to_string_lossy() == path.as_str(),
                None => false,
            }
        })
    }

    /// 「始终允许」档的免询问放行留痕（不问，但必须落账）
    ///
    /// 目标粒度 = 本次请求的路径本身（与插件直请路径的「记住」同一套
    /// [`GrantScope::Exact`] 规则）：记录是**前缀**，逐个目标访问按目标累积。
    /// 上溯到父目录落账等于替用户扩大授权范围（家里直子目录一落就是整个家目录），
    /// 正是这个档位最该避免的一侧偏差。
    ///
    /// 落账失败 / 容量上限（[`GrantOutcome::DroppedByCap`]）都**不影响放行方向**：
    /// 档位的语义是「不问」，留痕是它的义务，但留不下痕时拒绝访问是更坏的结果
    /// （用户明确配了这个档位；且硬闸门在更靠前的位置已经拦过一遍）。
    async fn land_auto_allow(&self, plugin_id: &str, canonical: &Path, ops: FsOps) {
        let target = canonical.to_string_lossy().to_string();
        match self
            .auth_records
            .grant(
                plugin_id,
                AuthResource::Fs,
                &target,
                &ops.to_wire(),
                AuthRecordSource::AlwaysAllow,
            )
            .await
        {
            Ok(GrantOutcome::Stored) => {
                tracing::debug!(
                    plugin_id = %plugin_id,
                    path = %target,
                    ops = ops.as_wire_str(),
                    "fs_auth: 始终允许档，免询问放行并落账"
                );
            }
            // 计数与 warn 都在落账点（`AuthPolicyStore::grant`）出，这里不重复
            Ok(GrantOutcome::DroppedByCap) => {}
            Err(e) => {
                tracing::warn!(
                    plugin_id = %plugin_id,
                    path = %target,
                    error = %e,
                    "fs_auth: 始终允许档的落账失败（放行方向不变）"
                );
            }
        }
    }

    /// 随包服务型插件的**免询问放行**（issue #6 D4）
    ///
    /// 判据不在这里：调用方（`PluginHost::preauthorize_plugin`）先按「来源非
    /// `UserInstalled` **且** manifest 角色驱动（L1/L2）」裁定，本方法只做
    /// 「落账 + 不弹窗」这一件事。
    ///
    /// 落账来源 = [`AuthRecordSource::Service`]：与用户确认的 `User`、策略档的
    /// `AlwaysAllow` 区分开，安全面板才能解释「这条授权来自随包服务，不是用户点的」。
    /// 落账粒度 = 路径本身（与插件直请路径的 `GrantScope::Exact` 同口径）：服务声明
    /// 什么就放行什么；上溯父目录等于替用户扩大授权面。
    ///
    /// 失败（库错 / 容量上限）**不阻断激活**：记录缺位的后果是后续访问重新走询问层
    /// （安全方向不变，只是回到未豁免前的噪声），比「服务起不来」可接受。
    ///
    /// @returns 成功落账的路径条数（日志 / 测试用）
    pub async fn grant_service_paths(
        &self,
        plugin_id: &str,
        paths: &[String],
        ops: FsOps,
    ) -> usize {
        let mut stored = 0usize;
        for path in paths {
            let Some(target) = Self::grant_target(path, GrantScope::Exact) else {
                tracing::warn!(
                    plugin_id = %plugin_id,
                    path = %path,
                    "fs_auth: 服务型免询问放行的目标规范化失败，跳过落账"
                );
                continue;
            };
            match self
                .auth_records
                .grant(
                    plugin_id,
                    AuthResource::Fs,
                    &target,
                    &ops.to_wire(),
                    AuthRecordSource::Service,
                )
                .await
            {
                Ok(GrantOutcome::Stored) => stored += 1,
                Ok(GrantOutcome::DroppedByCap) => {}
                Err(e) => tracing::warn!(
                    plugin_id = %plugin_id,
                    path = %target,
                    error = %e,
                    "fs_auth: 服务型免询问放行落账失败（后续访问会重新询问）"
                ),
            }
        }
        tracing::info!(
            plugin_id = %plugin_id,
            stored,
            requested = paths.len(),
            ops = ops.as_wire_str(),
            "fs_auth: 随包服务型插件免询问放行"
        );
        stored
    }

    /// 落账 allow 记录（用户勾「记住」后点头的路径，操作集 = 本次请求）
    async fn land_allow_records(&self, request: &PendingRequest) {
        for path in &request.paths {
            let Some(target) = Self::grant_target(path, request.grant_scope) else {
                tracing::warn!(
                    plugin_id = %request.plugin_id,
                    path = %path,
                    "fs_auth: 授权目标规范化失败，跳过落账"
                );
                continue;
            };
            if let Err(e) = self
                .auth_records
                .grant(
                    &request.plugin_id,
                    AuthResource::Fs,
                    &target,
                    &request.ops.to_wire(),
                    AuthRecordSource::User,
                )
                .await
            {
                tracing::warn!(
                    plugin_id = %request.plugin_id,
                    error = %e,
                    "fs_auth: 授权记录落账失败"
                );
            }
        }
        tracing::info!(
            plugin_id = %request.plugin_id,
            origin = request.origin.as_str(),
            grant_scope = request.grant_scope.as_str(),
            ops = request.ops.as_wire_str(),
            granted_count = request.paths.len(),
            "fs_auth: user allowed and remembered the grant"
        );
    }

    /// 落账 deny 记录（「以后都拒绝」：该目标与其子树此后被第 0 层直接拦下）
    ///
    /// 粒度与 allow 走同一套规则（`grant_scope`），否则「取消授权」与「以后都拒绝」
    /// 在同一目录上会覆盖不同的子树；来源固定 `user_deny`（界面按它标「用户拒绝」）。
    async fn land_deny_records(&self, request: &PendingRequest) {
        for path in &request.paths {
            let Some(target) = Self::grant_target(path, request.grant_scope) else {
                tracing::warn!(
                    plugin_id = %request.plugin_id,
                    path = %path,
                    "fs_auth: 拒绝目标规范化失败，跳过落账"
                );
                continue;
            };
            if let Err(e) = self
                .auth_records
                .deny(
                    &request.plugin_id,
                    AuthResource::Fs,
                    &target,
                    AuthRecordSource::UserDeny,
                )
                .await
            {
                tracing::warn!(
                    plugin_id = %request.plugin_id,
                    error = %e,
                    "fs_auth: 拒绝记录落账失败"
                );
            }
        }
        tracing::info!(
            plugin_id = %request.plugin_id,
            origin = request.origin.as_str(),
            grant_scope = request.grant_scope.as_str(),
            denied_count = request.paths.len(),
            "fs_auth: user denied forever, deny records written"
        );
    }

    /// 「记住」时落账到授权记录的目标（规范化 + 粒度规则）
    ///
    /// - [`GrantScope::Exact`]：目录 → 目录本身；文件 → 文件本身；
    /// - [`GrantScope::Directory`]：目录 → 自身；文件 → 所在父目录（选择器语义，
    ///   见 [`directory_scope_target`]）。
    ///
    /// 记录里存**规范化路径**，判定侧同一规范化，避免 `\\?\` 前缀 /
    /// 符号链接造成「明明授权了却仍弹窗」。规范化失败（路径不存在且无父目录，极少）
    /// 返回 `None`，调用方跳过落账而不是存一个永远匹配不上的目标。
    ///
    /// 内容 URI（SAF，[`is_content_uri`]）不受规范化影响，按原样落账（见
    /// [`authorization_key`]）；目录粒度对它退化为精确——内容 URI 不是路径，
    /// 「父目录」这个概念不存在（树 URI 本身就是目录，文档 URI 上溯会得到
    /// authority 前缀这种既非目录也不可比较的目标）。
    fn grant_target(path: &str, scope: GrantScope) -> Option<String> {
        let key = match authorization_key(path) {
            Some(key) => key.to_string_lossy().to_string(),
            None => {
                // 规范化失败的既有口径由调用方点名（各调用点有各自的上下文日志），
                // 这里不再重复打印
                return None;
            }
        };
        Some(match scope {
            GrantScope::Exact => key,
            GrantScope::Directory if is_content_uri(&key) => key,
            GrantScope::Directory => directory_scope_target(&key),
        })
    }

    /// 批量请求目录授权（`check_batch`：落账粒度 = 精确，来源 = 插件直请）
    ///
    /// 已授权路径直接放行；未授权路径合并为**一次**弹窗询问，
    /// 全部同意才返回 `true`（任一拒绝或超时即 `false`）。
    /// 供插件 activate 时集中申请数据目录访问权、以及 `host-fs.request-auth`
    /// 预申请路径——两处口径都是「这些路径要能读写」（与旧版无操作维度时一致）。
    pub async fn check_batch(&self, plugin_id: &str, paths: &[String], ops: FsOps) -> bool {
        self.check_batch_scoped(plugin_id, paths, ops, GrantScope::Exact, AuthOrigin::Fs)
            .await
    }

    /// 系统文件选择器结果的授权校验（`host-platform.pick-*` 专用入口）
    ///
    /// 契约（见 WIT `host-platform.pick-files` 注释）：
    /// - 命中已授权目录记录 / 第一方归属目录的路径**静默放行**（不弹框）；
    /// - 只就**未授权部分**弹一次框，落账粒度按所在目录（`GrantScope::Directory`），
    ///   使同目录后续选择免弹；
    /// - 拒绝 / 超时 / 无弹窗通道（无头上下文）→ `false`，调用方据此 `Err`，
    ///   **不得**回传路径（fail-visible：不允许把「被拒」降级成「用户没选」）。
    ///
    /// 操作集 [`FsOps::READ_WRITE`]：用户在选择器里点头的是「这个目录可以用」，
    /// 与旧版无操作维度时的语义逐字一致（真实读 / 写仍各过 `fs:read` / `fs:write`
    /// 权限门——选择器不隐含权限位）。
    pub async fn authorize_picked(&self, plugin_id: &str, paths: &[String]) -> bool {
        self.check_batch_scoped(
            plugin_id,
            paths,
            FsOps::READ_WRITE,
            GrantScope::Directory,
            AuthOrigin::Picker,
        )
        .await
    }

    /// 批量校验本体（`check_batch` 与 `authorize_picked` 共用）
    async fn check_batch_scoped(
        &self,
        plugin_id: &str,
        paths: &[String],
        ops: FsOps,
        grant_scope: GrantScope,
        origin: AuthOrigin,
    ) -> bool {
        let mut ungranted: Vec<String> = Vec::new();
        // 整批共用一次弹窗，档位取**首个未授权路径**判定时的档位（同一批内档位
        // 理论上一致；取首个而不是最后一个，是为了让「用户看到的弹窗」对应
        // 最早触发它的那次判定）
        let mut ask_strategy: Option<AuthStrategy> = None;

        for path in paths {
            // 内容 URI（Android SAF 树 / 文档 URI）不是路径：规范化与授权记录
            // （按路径前缀比较）都不适用。它由系统选择器产生、授权由系统侧持久
            // （`takePersistableUriPermission`）持有，本校验器对它的判据只有
            // 「形状合法」（[`is_content_uri`]）——合法即静默放行，不弹框。
            // 这里必须**显式**分支：走下面的 `canonicalize_path` 会把一条合法的
            // 树 URI 判成规范化失败，把「用户刚选的目录」报成「未授权」。
            if is_content_uri(path) {
                continue;
            }
            let canonical = match Self::canonicalize_path(path) {
                Some(c) => c,
                None => {
                    tracing::warn!(plugin_id = %plugin_id, path = %path, "fs_auth: path canonicalization failed");
                    return false;
                }
            };

            match self.decide_without_dialog(plugin_id, &canonical, ops).await {
                // 硬拒绝：整批失败且**不为它弹窗**（征求同意不该发生在已拒绝的目标上）
                NoDialogDecision::Denied => {
                    tracing::info!(
                        plugin_id = %plugin_id,
                        path = %path,
                        ops = ops.as_wire_str(),
                        "fs_auth: batch denied by explicit deny record"
                    );
                    return false;
                }
                NoDialogDecision::Allowed(_) => continue,
                NoDialogDecision::Ask(strategy) => {
                    ask_strategy.get_or_insert(strategy);
                    // 入队 / 弹窗 / 落账全部用**规范路径**：判定用的是它，用户看到的也必须是它
                    // （原串里的符号链接在 30s 弹窗窗口内可被换掉，落账会落到别处）。
                    ungranted.push(canonical.to_string_lossy().into_owned());
                }
            }
        }

        if ungranted.is_empty() {
            return true;
        }

        self.request_user_auth_batch(
            plugin_id,
            &ungranted,
            ops,
            grant_scope,
            origin,
            ask_strategy.unwrap_or(AuthStrategy::Default),
        )
        .await
    }

    /// 查询路径是否已授权（含所需操作集），**不弹窗**
    ///
    /// 两个无弹窗消费者共用它，语义都是「没有授权就是没有」：
    /// - WASI 预打开目录校验（**仅 worker 类别可达**——非 worker 声明
    ///   preopen 已被加载期闸门拒绝）：只为已授权目录建 preopen，防止插件借自身
    ///   storage 配置（config 可由插件写）指向任意路径绕过授权弹窗；
    /// - 任务单元（core-task 池线程）：未授权即 fail-visible 拒绝，绝不从池线程弹窗
    ///   （弹窗会占用池槽位最长 30s，且用户在错误的时机看到错误的问题）。
    ///
    /// `needed` = 该消费者要放行的能力集：预打开按声明档位（只读 → 读；读写 → 读+写），
    /// 任务单元按单元种类。**带操作集是必须的**：否则「授权读」就等于「读写都行」，
    /// 无弹窗面会把弹窗面刚做的操作拆分原地架空。
    pub async fn is_granted(&self, plugin_id: &str, path: &str, needed: FsOps) -> bool {
        // 内容 URI：本校验器不持有其授权（同 [`Self::check`] 的分支理由）
        if is_content_uri(path) {
            return false;
        }
        let Some(canonical) = Self::canonicalize_path(path) else {
            return false;
        };
        matches!(
            self.decide_without_dialog(plugin_id, &canonical, needed)
                .await,
            NoDialogDecision::Allowed(_)
        )
    }

    /// 弹窗请求用户授权（批量：一次弹窗展示全部未授权路径）
    ///
    /// `grant_scope` / `origin` 只影响「记住」的落账粒度与弹窗文案，**不影响
    /// 放行判据**——放行只看免弹窗判定（`decide_without_dialog`）。`ops` 同时决定
    /// 弹窗文案（读取 / 写入 / 读写）与「记住」落账的操作集。
    /// `strategy` 是**弹出时**的档位：写进待应答请求（应答按它落账）并发给前端
    /// （前端据此决定给不给「记住」按钮），pop 之后不再重读。
    async fn request_user_auth_batch(
        &self,
        plugin_id: &str,
        paths: &[String],
        ops: FsOps,
        grant_scope: GrantScope,
        origin: AuthOrigin,
        strategy: AuthStrategy,
    ) -> bool {
        let request_id = uuid::Uuid::new_v4().to_string();
        let (reply_tx, reply_rx) = oneshot::channel();

        {
            let mut pending = self.pending_requests.lock().await;
            pending.push(PendingRequest {
                request_id: request_id.clone(),
                plugin_id: plugin_id.to_string(),
                paths: paths.to_vec(),
                ops,
                grant_scope,
                origin,
                strategy,
                reply_tx,
            });
        }

        // 发送弹窗事件到前端（paths 数组 + path 兼容字段 = 首个路径）
        let payload = serde_json::json!({
            "requestId": request_id,
            "pluginId": plugin_id,
            "paths": paths,
            "path": paths.first().cloned().unwrap_or_default(),
            "operation": ops.as_wire_str(),
            "grantScope": grant_scope.as_str(),
            "origin": origin.as_str(),
            "strategy": strategy.as_str(),
        });

        // 无头上下文（测试）没有投递口，无法弹窗：移除已入队请求，保守拒绝
        let Some(emit) = self.emit.as_ref() else {
            let mut pending = self.pending_requests.lock().await;
            pending.retain(|r| r.request_id != request_id);
            tracing::warn!(
                plugin_id = %plugin_id,
                "fs_auth: headless context (no prompt emitter), denying auth request"
            );
            return false;
        };

        if let Err(e) = emit("plugin:fs-auth-request", payload) {
            // 事件未送达前端：请求永远不会被响应，移除已入队条目避免 pending 泄漏
            let mut pending = self.pending_requests.lock().await;
            pending.retain(|r| r.request_id != request_id);
            tracing::error!(error = %e, "fs_auth: failed to emit auth request event");
            return false;
        }

        // 等待用户回复（超时 30 秒自动拒绝）
        match tokio::time::timeout(self.prompt_timeout, reply_rx).await {
            Ok(Ok(allowed)) => {
                tracing::info!(
                    plugin_id = %plugin_id,
                    paths = ?paths,
                    allowed = allowed,
                    "fs_auth: user responded (batch)"
                );
                allowed
            }
            _ => {
                tracing::warn!(
                    plugin_id = %plugin_id,
                    paths = ?paths,
                    "fs_auth: batch auth request timed out or cancelled"
                );
                let mut pending = self.pending_requests.lock().await;
                pending.retain(|r| r.request_id != request_id);
                false
            }
        }
    }

    /// 旧版扁平授权前缀回退（`plugin_storage.fs_granted_paths`，**只读**）
    ///
    /// 存量用户的既有目录授权继续生效：命中任一前缀即放行，**视作读写都授权**
    /// （旧记录没有操作维度）。新授权一律进授权记录表，
    /// 本表不再被写入（写入方法只剩测试用的 [`Self::seed_legacy_granted_path`]）。
    ///
    /// 只在新表**没有任何 allow 记录命中**时才被走到（见 `decide_without_dialog`）：
    /// 用户显式管理过的子树，旧记录对它作废。
    async fn legacy_prefix_matches(&self, plugin_id: &str, canonical: &Path) -> bool {
        let storage_key = "fs_granted_paths".to_string();
        let granted = match self.storage.get(plugin_id, &storage_key).await {
            Ok(Some(serde_json::Value::Array(arr))) => arr,
            _ => return false,
        };

        for prefix_val in &granted {
            if let Some(prefix_str) = prefix_val.as_str() {
                // 与检查路径同一规范化（含 \?\ 剥离），保证两端格式一致
                if let Some(prefix_path) = Self::canonicalize_path(prefix_str) {
                    // Path::strip_prefix 按组件剥离：成功即表示 canonical 位于授权前缀之下，
                    // 组件边界天然防止 `.wasmnest` 误匹配 `.wasmnest-other` 这类相邻目录
                    if canonical.strip_prefix(&prefix_path).is_ok() {
                        return true;
                    }
                }
            }
        }

        false
    }

    /// 弹窗请求用户授权（单路径：操作集就是本次操作；`strategy` 语义同批量入口）
    async fn request_user_auth(
        &self,
        plugin_id: &str,
        path: &str,
        ops: FsOps,
        strategy: AuthStrategy,
    ) -> bool {
        let request_id = uuid::Uuid::new_v4().to_string();

        let (reply_tx, reply_rx) = oneshot::channel();

        {
            let mut pending = self.pending_requests.lock().await;
            pending.push(PendingRequest {
                request_id: request_id.clone(),
                plugin_id: plugin_id.to_string(),
                paths: vec![path.to_string()],
                ops,
                grant_scope: GrantScope::Exact,
                origin: AuthOrigin::Fs,
                strategy,
                reply_tx,
            });
        }

        // 发送弹窗事件到前端
        let payload = serde_json::json!({
            "requestId": request_id,
            "pluginId": plugin_id,
            "path": path,
            "operation": ops.as_wire_str(),
            "grantScope": GrantScope::Exact.as_str(),
            "origin": AuthOrigin::Fs.as_str(),
            "strategy": strategy.as_str(),
        });

        // 无头上下文（测试）没有投递口，无法弹窗：移除已入队请求，保守拒绝
        let Some(emit) = self.emit.as_ref() else {
            let mut pending = self.pending_requests.lock().await;
            pending.retain(|r| r.request_id != request_id);
            tracing::warn!(
                plugin_id = %plugin_id,
                path = %path,
                "fs_auth: headless context (no prompt emitter), denying auth request"
            );
            return false;
        };

        if let Err(e) = emit("plugin:fs-auth-request", payload) {
            // 事件未送达前端：请求永远不会被响应，移除已入队条目避免 pending 泄漏
            let mut pending = self.pending_requests.lock().await;
            pending.retain(|r| r.request_id != request_id);
            tracing::error!(error = %e, "fs_auth: failed to emit auth request event");
            return false;
        }

        // 等待用户回复（超时 30 秒自动拒绝）
        match tokio::time::timeout(self.prompt_timeout, reply_rx).await {
            Ok(Ok(allowed)) => {
                tracing::info!(
                    plugin_id = %plugin_id,
                    path = %path,
                    allowed = allowed,
                    "fs_auth: user responded"
                );
                allowed
            }
            _ => {
                tracing::warn!(
                    plugin_id = %plugin_id,
                    path = %path,
                    "fs_auth: auth request timed out or cancelled"
                );
                // 超时后移除 pending request
                let mut pending = self.pending_requests.lock().await;
                pending.retain(|r| r.request_id != request_id);
                false
            }
        }
    }

    /// **测试专用**：预置一条旧版扁平授权前缀（`plugin_storage.fs_granted_paths`）
    ///
    /// 旧表自迁移起退化为只读回退：生产路径（`respond` 落账）只写授权记录表，
    /// 本方法是**唯一**写入口——闭环用例（session_e2e / task_e2e /
    /// wasi_e2e 预打开）与 legacy 回退用例都靠它构造存量用户状态。
    /// 粒度规则与旧实现逐字一致（目录 → 自身；已存在文件 → 自身；不存在路径 → 父目录）。
    ///
    /// **常编译 pub（wasm-core 纯净性收口后）**：原 `#[cfg(test)]`（wasm-core
    /// 内部测试可见）；lib 集成测试（session_e2e，独立测试二进制）看不到 cfg(test)
    /// 项，提为常编译 pub 供 `wasmnest_wasm_core::…` 消费。
    pub async fn seed_legacy_granted_path(
        &self,
        plugin_id: &str,
        path: &str,
    ) -> anyhow::Result<()> {
        let storage_key = "fs_granted_paths".to_string();

        let mut granted: Vec<serde_json::Value> =
            match self.storage.get(plugin_id, &storage_key).await {
                Ok(Some(serde_json::Value::Array(arr))) => arr,
                _ => Vec::new(),
            };

        // 授权粒度精确化：目录 → 目录本身；已存在文件 → 文件本身；不存在路径
        // （将写入/创建）→ 父目录。不再无条件提取父目录——预授权 home 直子目录
        // （~/.codex、~/.pi、~/.npmrc 等）时父目录为 home 根，一次授权覆盖整个
        // home，架空"访问未授权目录按需弹窗"的兜底（实测 fs_granted_paths 落
        // home 根，任何访问均前缀命中"已授权"、永不弹窗）
        let prefix = if path.is_empty() {
            String::new()
        } else {
            let p = Path::new(path);
            if p.is_dir() {
                p.to_string_lossy().to_string()
            } else if p.exists() {
                p.to_string_lossy().to_string()
            } else {
                p.parent()
                    .map(|pp| pp.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.to_string())
            }
        };

        if !prefix.is_empty() && !granted.iter().any(|v| v.as_str() == Some(prefix.as_str())) {
            granted.push(serde_json::Value::String(prefix));
        }

        self.storage
            .set(plugin_id, &storage_key, serde_json::Value::Array(granted))
            .await?;

        Ok(())
    }

    /// 规范化路径（解析 `.` / `..` / 符号链接，绝对化）
    ///
    /// **禁止「路径不存在就原样返回」的兜底**（2026-11-02 安全审查 #40 / P0-1）：
    /// 未解析的 `..` 只是普通组件，组件级前缀匹配（`strip_prefix`）照样命中，
    /// 于是 `<授权目录>/x/../../outside` 被判成「在授权目录内」，而落盘时 OS 解析
    /// `..` 真的写到授权目录外——一个 `fs:write` 授权即可覆写任意文件（含 `~/.bashrc`
    /// ⇒ 任意代码执行）。旧实现的这条兜底正是沙箱逃逸的唯一入口。
    ///
    /// 解析口径与 OS 逐组件解析**等价**：
    /// - 已存在的部分走 `canonicalize`（解析符号链接、统一分隔符、剥 Windows `\\?\`）；
    /// - 不存在的组件只做**词法**消解（`.` 丢弃 / `..` 回退一层）——不存在的目录
    ///   不可能是符号链接；`..` 回退到已存在目录后，后续组件**重新**参与存在性
    ///   判定（不设「已越过存在段」的短路，否则回退后再进入的符号链接逃过解析）；
    /// - `..` 作用于已存在的**非目录**返回 `None`（OS 同样报 `ENOTDIR`，不能放行）；
    /// - 相对路径不做词法推导（无法确定基准），存在则 canonicalize，不存在则 `None`。
    ///
    /// 返回 `None` 即硬闸门：调用方按拒绝处理，**不得**降级为原始路径继续判定
    /// （既有用例 `always_allow_does_not_bypass_path_canonicalization_hard_gate`）。
    fn canonicalize_path(path: &str) -> Option<PathBuf> {
        let p = Path::new(path);
        // 相对路径：基准是进程 cwd，词法推导没有意义（`../x` 推不出绝对位置），
        // 存在就交给 canonicalize，不存在即拒——与旧行为在「能否匹配绝对前缀」上一致
        if !p.is_absolute() {
            return p.canonicalize().ok().map(|pb| strip_verbatim_prefix(&pb));
        }
        // 快路径：目标已存在 → 一次 canonicalize 就是 OS 语义（含 `..` 与符号链接）。
        // 这条路径覆盖授权记录（记录里存的是已存在的目录 / 文件）与既有文件读写，
        // 不因下面逐组件解析而变慢。
        if let Ok(canon) = p.canonicalize() {
            return Some(strip_verbatim_prefix(&canon));
        }

        let mut resolved = PathBuf::new();
        // 逐组件：已存在的组件一律 canonicalize（解析符号链接）；不存在的组件只做
        // 词法处理。不设「已越过存在段」的短路——`..` 回退可能把游标带回已存在
        // 目录，后续组件必须重新参与存在性判定（否则目录内的符号链接逃过解析：
        // 授权判定看着在目录内，落盘却跟着链接走到目录外）。
        for component in p.components() {
            match component {
                Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
                Component::RootDir => resolved.push(Component::RootDir.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    // 已存在段：非目录不能有父目录（OS 的 ENOTDIR）
                    if resolved.exists() && !resolved.is_dir() {
                        return None;
                    }
                    // `pop` 到根之外返回 false：`/..` 仍是 `/`（OS 语义），继续
                    resolved.pop();
                }
                Component::Normal(name) => {
                    resolved.push(name);
                    if resolved.exists() {
                        resolved = resolved.canonicalize().ok()?;
                    }
                }
            }
        }
        if resolved.as_os_str().is_empty() {
            return None;
        }
        Some(strip_verbatim_prefix(&resolved))
    }

    /// 供**真实 IO** 复用的规范化入口（授权判定与落盘必须用同一份已解析路径）
    ///
    /// 「校验一份、落盘另一份」本身就是洞的温床：只要两侧对 `..` / 符号链接的解释
    /// 有任何一处不同，校验通过的路径就会写去别处（2026-11-02 审查 #40 修复建议 2）。
    /// `host_api::fs` 的读 / 写 / 复制 / 删除都在授权后按本函数的返回值落盘。
    pub fn resolve_for_io(path: &str) -> Option<PathBuf> {
        Self::canonicalize_path(path)
    }
}

/// 是否内容 URI（Android SAF：`content://<authority>/tree/<docId>` 或 `/document/<docId>`）
///
/// ## 为什么授权判定需要它
///
/// 移动端系统目录选择器交回的是 SAF 树 URI，不是文件路径。整套授权链是按「路径」
/// 建的（规范化 → 前缀比较 → 记录落账），`content://` 既不是绝对路径、也无法
/// `canonicalize`：过去它在 [`FsAuthChecker::canonicalize_path`] 处被判成规范化
/// 失败，于是用户刚选中的目录立刻被报「未授权」。
///
/// 判据口径：
/// - 这类目标的操作权**不在本校验器**——由 Android 持久的 URI 授权
///   （`takePersistableUriPermission`，选择时即落）与 `ContentResolver` 访问检查
///   兜底；插件对这些 URI 的原语访问不经 `host-fs`（宿主侧 SAF 访问执行者自己会
///   撞 `SecurityException`），所以这里不再叠一层路径授权。
/// - 本函数只做**形状**判定，且不额外收紧：共享目录注册表
///   （`wasmnest-server-peer-net` 的 `SharedDirStore`）与宿主 picker 端口都只挡
///   「不以 `content://` 开头」的输入，三条入口必须同尺（同一 URI 不能一边能注册
///   一边被授权门拒掉）。URI 语法本身的细节（authority 合法性等）交给
///   `ContentResolver` 报错，不在这里二次猜测。
/// - 仅 `content://` 开这一道：`file://` / `http://` / `data:` 等其它 scheme 仍按
///   普通路径走进规范化（并失败），不得借这条分支绕开路径授权。
pub fn is_content_uri(path: &str) -> bool {
    path.starts_with("content://")
}

/// 授权判定 / 落账用的目标键：内容 URI 原样保留，其余走真实路径规范化
///
/// 两者不能混用：内容 URI 交给 `canonicalize_path` 恒失败，而路径若跳过规范化
/// 就会丢掉 `..` / 符号链接解析（2026-11-02 审查 #40 的洞）。唯一的分派点在此，
/// 判定侧（[`FsAuthChecker::check`] 等）与落账侧（`grant_target`）都经它取键。
fn authorization_key(path: &str) -> Option<PathBuf> {
    if is_content_uri(path) {
        return Some(PathBuf::from(path));
    }
    FsAuthChecker::canonicalize_path(path)
}

/// 「目录粒度」授权的落账目标：选到目录 → 目录本身；选到文件 → 所在父目录
///
/// 与 [`FsAuthChecker::grant_target`] 里 `GrantScope::Exact` 的粒度规则不同：那里对
/// **文件**落账到文件本身（插件直请路径时用户点的就是那个文件）；选择器场景用户点头
/// 的是「这个目录」，故取父目录。取不到父目录（盘符根 / 相对路径）时退回原路径——
/// 宁可判据保守，也不要凭空授权一个更大的前缀。
pub(crate) fn directory_scope_target(path: &str) -> String {
    let p = Path::new(path);
    if p.is_dir() {
        return path.to_string();
    }
    p.parent()
        .map(|pp| pp.to_string_lossy().to_string())
        .filter(|parent| !parent.is_empty())
        .unwrap_or_else(|| path.to_string())
}

/// 剥掉 Windows canonicalize 的 `\\?\` verbatim 前缀，统一路径格式
#[cfg(windows)]
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(not(windows))]
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// 第一方集成目录判定的可注入 home 变体（测试用临时目录构造伪 HOME，
/// 与 `component.rs::resolve_preopen_dirs_with_home` 同一形态）
///
/// `home = None` 时 `Home` 形态**不放开**（只剩段名形态可用）：取不到家目录就把
/// `~/.agents` 这类清单退化成「任意位置的 `.agents` 段」是反向的降级。
///
/// **纯净性收口（P0-2）**：清单改为参数注入（[`FsAuthChecker::new`] 第 3 参），
/// 判定逻辑（机制）留本 crate 不变；空表 = 恒不命中。
fn first_party_dir_matches_with_home(
    table: &[(&'static str, Vec<TrustedDir>)],
    plugin_id: &str,
    canonical: &Path,
    home: Option<&Path>,
) -> bool {
    let Some((_, dirs)) = table.iter().find(|(id, _)| *id == plugin_id) else {
        return false;
    };
    dirs.iter().any(|d| match d {
        TrustedDir::Home(rel) => match home {
            // 组件边界匹配（strip_prefix）：`~/.agents` 不覆盖 `~/.agentsx`
            Some(h) => canonical.strip_prefix(h.join(rel)).is_ok(),
            None => false,
        },
        TrustedDir::ProjectSegment(seg) => path_has_named_segment(canonical, seg),
    })
}

/// 路径的**自身或任一祖先目录段**是否恰为 `seg`（段名全等，不是子串）
///
/// 命中 `<project>/.claude`（目录本身）与 `<project>/.claude/settings.json`、
/// `<project>/.claude/hooks/x.py`（后代），不命中 `<project>/.claudex/…`
/// 与 `<project>/x.claude/…`——旧实现用 `contains(".claude/")` 子串，相邻命名一并放过。
fn path_has_named_segment(canonical: &Path, seg: &str) -> bool {
    canonical
        .ancestors()
        .any(|a| a.file_name().is_some_and(|name| name == seg))
}

#[cfg(test)]
mod tests;

// ==================== FsAuthGate 端口实现（常编译） ====================
//
// crate 内机制面（approval / 域测试夹具）经端口 trait 消费授权判定；宿主
// 切换后宿主 FsAuthChecker（白名单 / 弹窗真源）另行实现同一 trait 注入。
// **常编译**（`bare-host` / `common-host` 两个形态 feature 已于
// 2026-10-13 单形态收口退休，本 impl 的常编译语义不变）：统一 `WasmHostContext`
// 的 `fs_auth` 槽收敛为
// `Arc<dyn FsAuthGate>`（超集，见 `host_api/context.rs` 字段注释），桌面形态把
// 具体 `FsAuthChecker` 注入为 trait 对象——本 impl 不常编译则桌面 lib 编译红。
// 移动宿主在 `移动宿主` 侧实现同一 trait（其 SAF URI / 白名单管理语义
// 与桌面实现不同，B5 裁决保持注入式超集，不迁移）。

#[async_trait::async_trait]
impl crate::host_api::ports::FsAuthGate for FsAuthChecker {
    async fn check(
        &self,
        plugin_id: &str,
        path: &str,
        op: crate::host_api::ports::FsAuthOp,
    ) -> bool {
        let mapped = match op {
            crate::host_api::ports::FsAuthOp::Read => FsOp::Read,
            crate::host_api::ports::FsAuthOp::Write => FsOp::Write,
        };
        self.check(plugin_id, path, mapped).await
    }

    async fn check_batch(
        &self,
        plugin_id: &str,
        paths: &[String],
        op: crate::host_api::ports::FsAuthOp,
    ) -> bool {
        let mapped = match op {
            crate::host_api::ports::FsAuthOp::Read => FsOps::single(FsOp::Read),
            crate::host_api::ports::FsAuthOp::Write => FsOps::single(FsOp::Write),
        };
        self.check_batch(plugin_id, paths, mapped).await
    }
}
