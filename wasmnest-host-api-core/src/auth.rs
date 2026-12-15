//! 授权账本窄仓储端口
//!
//! ## 边界
//!
//! 端口只提供「按属主分区的**行读取** + **单目标行级编辑会话** + 清空」，
//! **不暴露** `rusqlite::Connection`，也不解释业务语义：
//!
//! - 策略三档、容量上限、`user` 来源优先、allow 操作集合并、deny 优先、revoke 的
//!   两步边界、purge 的「一次锁内两条语句」——全部由 `wasm-core` 的状态转移函数
//!   决定（`security::auth_policy`）；
//! - 适配器只执行「读一行 / 数一行 / 插一行 / 改一行 / 删一行」。
//!
//! ## 事务边界（如实保留，不在迁移里悄悄增强）
//!
//! - `edit_records` = **一次持锁会话**内恰好执行一次回调；会话内多条语句各走
//!   autocommit（与迁移前 `grant`/`deny` 的单锁多语句同形）；
//! - `revoke` 在核心侧调用**两次** `edit_records`（先删 allow、再落 deny），
//!   两步之间没有跨步骤事务——这是现状，不是缺陷；
//! - `purge` 一次调用内删记录 + 删策略，**不**显式开事务（与迁移前一致）。
//!
//! ## 为什么资源用 `&str`
//!
//! `AuthResource` 是核心的类型（`wasm-core::security::auth_policy`），本 crate 不得
//! 反向依赖核心。资源词汇经 `&str` 传入，合法性由核心在调用前保证。

/// 授权记录行（端口投影；字段与 `plugin_auth_records` 列一一对应）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRow {
    /// 行 id（`plugin_auth_records.id`）
    pub id: i64,
    /// 目标（文件路径 / URL 前缀）
    pub target: String,
    /// `allow` / `deny`（词汇真源在核心）
    pub effect: String,
    /// 操作集（`read` / `write` / …；deny 行为空）
    pub ops: Vec<String>,
    /// 前缀匹配（目录 / 路径段语义由核心判定）
    pub prefix_match: bool,
    /// 来源（`user` / `user-deny` / `policy` …；词汇真源在核心）
    pub source: String,
    /// 落账时间（毫秒时间戳）
    pub created_at: i64,
}

/// 单目标行级编辑会话（实现方持锁；**不**暴露连接）
pub trait AuthRecordEdit {
    /// 读该目标指定效果的行（`allow` / `deny`）
    fn read(&mut self, effect: &str) -> Result<Option<LedgerRow>, LedgerError>;
    /// 该 `(owner, resource)` 的记录总数（容量检查用，含 allow + deny）
    fn count_all(&mut self) -> Result<usize, LedgerError>;
    /// 插入一行；返回新行 id
    fn insert(
        &mut self,
        effect: &str,
        ops: &[String],
        prefix_match: bool,
        source: &str,
        created_at: i64,
    ) -> Result<i64, LedgerError>;
    /// 按行 id 更新 ops / source / created_at（不改变 target / effect / prefix_match）
    fn update(&mut self, row: &LedgerRow) -> Result<(), LedgerError>;
    /// 删除该目标指定效果的行；返回删除行数
    fn delete(&mut self, effect: &str) -> Result<usize, LedgerError>;
}

/// 编辑会话结果（核心策略函数用；适配器不解释业务语义）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditOutcome {
    /// 已写入（合并或新增）
    Stored,
    /// 容量已满，新目标被丢弃（既有语义：只拦新目标，不拦已有目标的合并）
    DroppedByCap,
    /// 删除了 n 行
    Removed(usize),
}

/// 端口错误（区分「数据库故障」与「数据损坏」，核心据此还原 `AppError` 分类）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// SQLite 执行失败（映射 `AppError::Database`）
    Database(String),
    /// 数据形态损坏（如 ops 列不是 JSON 数组；映射 `AppError::Internal`）
    Internal(String),
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LedgerError::Database(m) => write!(f, "{m}"),
            LedgerError::Internal(m) => write!(f, "{m}"),
        }
    }
}

/// 授权账本端口（对象安全；`Send + Sync` 支持多上下文实例）
pub trait AuthLedger: Send + Sync {
    /// 读策略档位原始值（无行 = `None`；非法值由核心回落 default）
    fn read_strategy(&self, owner: &str, resource: &str) -> Result<Option<String>, LedgerError>;

    /// 写策略档位（upsert）
    fn write_strategy(&self, owner: &str, resource: &str, value: &str) -> Result<(), LedgerError>;

    /// 判定读面：该 `(owner, resource)` 全部记录，顺序 = `ORDER BY effect, target`
    fn records_for_match(&self, owner: &str, resource: &str)
        -> Result<Vec<LedgerRow>, LedgerError>;

    /// 读模型：该 owner 全部记录（含所属资源），顺序 = `ORDER BY resource, created_at, id`
    fn overview_records(&self, owner: &str) -> Result<Vec<(String, LedgerRow)>, LedgerError>;

    /// 在**一次持锁会话**内执行 `edit`（恰好一次）；实现不得在回调外重试/补写
    fn edit_records(
        &self,
        owner: &str,
        resource: &str,
        target: &str,
        edit: &mut dyn FnMut(&mut dyn AuthRecordEdit) -> Result<EditOutcome, LedgerError>,
    ) -> Result<EditOutcome, LedgerError>;

    /// 卸载清空：删该 owner 的全部记录 + 策略，返回 `(records, policies)`
    fn purge(&self, owner: &str) -> Result<(usize, usize), LedgerError>;
}
