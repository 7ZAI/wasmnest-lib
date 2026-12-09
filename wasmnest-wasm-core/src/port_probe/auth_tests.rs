//! 授权账本行级编辑端口探针（容量 / 来源优先 / deny 保留 / revoke·purge 边界）
//!
//! ## 端口形状
//!
//! [`AuthLedger`] 只提供「按属主分区的行读取 + 在持锁会话内执行一次回调 + 清空」；
//! [`AuthRecordEdit`] 是**单目标行级会话**，只暴露该目标的行操作，不暴露
//! `rusqlite::Connection`。策略（容量、来源优先、ops 合并、deny 保留）仍在核心侧
//! 的 [`apply_grant`] / [`apply_deny`] / [`apply_revoke`] / [`apply_purge`] 里，
//! 适配器只执行行操作——这是「安全状态转移留核心、SQLite 只做受约束存取」的
//! 可编译证据。
//!
//! ## 事务边界
//!
//! 现有 `AuthPolicyStore::revoke` 是两步：先删 allow（一次锁/一条语句提交），
//! 再落 deny（另一次锁）。本探针的 [`apply_revoke`] 同样调用两次
//! `edit_records`，并有一条故意只做第一步的用例证明「中途失败时 allow 已删、
//! deny 未落」的既有边界；不把两步合并成一个新事务。
//!
//! `purge_plugin` 现有实现是在**一次锁内**顺序执行两条 delete（各自 autocommit），
//! 探针的 `purge` 保持同一形状（一次锁、两条语句、不显式开事务）。
//!
//! ## 真实 SQLite 与内存替身
//!
//! 两侧跑同一组策略序列，并与真实 `AuthPolicyStore` 的结果对账；只测 mock 不算
//! 证据。

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::port_probe::{memory_db, ProbeError};
use crate::security::auth_policy::{
    AuthRecordSource, AuthResource, AuthStrategy, GrantOutcome, AUTH_EFFECT_ALLOW,
    AUTH_EFFECT_DENY, AUTH_RECORDS_CAP,
};
use crate::AppError;

// ==================== 纯值 / 端口 ====================

/// 授权记录行（端口投影；字段与 `plugin_auth_records` 列一一对应）
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LedgerRow {
    pub id: i64,
    pub target: String,
    pub effect: String,
    pub ops: Vec<String>,
    pub prefix_match: bool,
    pub source: String,
    pub created_at: i64,
}

/// 单目标行级编辑会话（实现方持锁；不暴露连接）
pub(super) trait AuthRecordEdit {
    /// 读该目标指定效果的行（`allow` / `deny`）
    fn read(&mut self, effect: &str) -> Result<Option<LedgerRow>, ProbeError>;
    /// 该 (owner, resource) 的记录总数（容量检查用，含 allow + deny）
    fn count_all(&mut self) -> Result<usize, ProbeError>;
    /// 插入一行；返回新行 id
    fn insert(
        &mut self,
        effect: &str,
        ops: &[String],
        prefix_match: bool,
        source: &str,
        created_at: i64,
    ) -> Result<i64, ProbeError>;
    /// 按行 id 更新 ops / source / created_at（不改变 target/effect/prefix_match）
    fn update(&mut self, row: &LedgerRow) -> Result<(), ProbeError>;
    /// 删除该目标指定效果的行；返回删除行数
    fn delete(&mut self, effect: &str) -> Result<usize, ProbeError>;
}

/// 编辑会话结果（策略函数用；适配器不解释业务语义）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EditOutcome {
    Stored,
    DroppedByCap,
    Removed(usize),
}

/// 授权账本端口（对象安全；`Send + Sync` 支持多上下文实例）
pub(super) trait AuthLedger: Send + Sync {
    fn read_strategy(
        &self,
        owner: &str,
        resource: AuthResource,
    ) -> Result<Option<String>, ProbeError>;
    fn write_strategy(
        &self,
        owner: &str,
        resource: AuthResource,
        value: &str,
    ) -> Result<(), ProbeError>;

    /// 判定读面：该 (owner, resource) 全部记录，顺序 = `ORDER BY effect, target`
    fn records_for_match(
        &self,
        owner: &str,
        resource: AuthResource,
    ) -> Result<Vec<LedgerRow>, ProbeError>;

    /// 读模型：该 owner 全部记录，顺序 = `ORDER BY resource, created_at, id`
    fn overview_records(&self, owner: &str) -> Result<Vec<LedgerRow>, ProbeError>;

    /// 在**一次持锁会话**内执行 `edit`（恰好一次）；实现不得在回调外重试/补写
    fn edit_records(
        &self,
        owner: &str,
        resource: AuthResource,
        target: &str,
        edit: &mut dyn FnMut(&mut dyn AuthRecordEdit) -> Result<EditOutcome, ProbeError>,
    ) -> Result<EditOutcome, ProbeError>;

    /// 卸载清空：删该 owner 的全部记录 + 策略，返回 `(records, policies)`
    fn purge(&self, owner: &str) -> Result<(usize, usize), ProbeError>;
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

// ==================== 核心侧策略函数（探针版本，按现有语义逐条镜像） ====================

/// 落账 allow：同目标合并 ops、`user` 来源优先、容量只拦新目标
pub(super) fn apply_grant(
    ledger: &dyn AuthLedger,
    owner: &str,
    resource: AuthResource,
    target: &str,
    ops: &[String],
    source: AuthRecordSource,
) -> Result<GrantOutcome, ProbeError> {
    let outcome = ledger.edit_records(owner, resource, target, &mut |session| {
        if let Some(row) = session.read(AUTH_EFFECT_ALLOW)? {
            let mut merged = row.ops.clone();
            for op in ops {
                if !merged.iter().any(|known| known == op) {
                    merged.push(op.clone());
                }
            }
            let next_source = if row.source == AuthRecordSource::User.as_str() {
                row.source.clone()
            } else {
                source.as_str().to_string()
            };
            session.update(&LedgerRow {
                ops: merged,
                source: next_source,
                created_at: now_ms(),
                ..row
            })?;
            return Ok(EditOutcome::Stored);
        }

        let stored = session.count_all()?;
        if stored >= AUTH_RECORDS_CAP {
            return Ok(EditOutcome::DroppedByCap);
        }
        session.insert(AUTH_EFFECT_ALLOW, ops, false, source.as_str(), now_ms())?;
        Ok(EditOutcome::Stored)
    })?;

    Ok(match outcome {
        EditOutcome::Stored => GrantOutcome::Stored,
        EditOutcome::DroppedByCap => GrantOutcome::DroppedByCap,
        EditOutcome::Removed(_) => {
            return Err(ProbeError::Internal(
                "probe: grant edit returned Removed".to_string(),
            ))
        }
    })
}

/// 落账 deny：同目标已有 deny 行则只刷新来源/时间，不堆重复行
pub(super) fn apply_deny(
    ledger: &dyn AuthLedger,
    owner: &str,
    resource: AuthResource,
    target: &str,
    source: AuthRecordSource,
) -> Result<usize, ProbeError> {
    let outcome = ledger.edit_records(owner, resource, target, &mut |session| {
        if let Some(row) = session.read(AUTH_EFFECT_DENY)? {
            session.update(&LedgerRow {
                source: source.as_str().to_string(),
                created_at: now_ms(),
                ..row
            })?;
            return Ok(EditOutcome::Removed(0));
        }
        session.insert(AUTH_EFFECT_DENY, &[], false, source.as_str(), now_ms())?;
        Ok(EditOutcome::Removed(1))
    })?;
    Ok(match outcome {
        EditOutcome::Removed(n) => n,
        _ => 0,
    })
}

/// 移除 deny 行（只删 deny，不动同目标 allow）
pub(super) fn apply_remove_deny(
    ledger: &dyn AuthLedger,
    owner: &str,
    resource: AuthResource,
    target: &str,
) -> Result<usize, ProbeError> {
    let outcome = ledger.edit_records(owner, resource, target, &mut |session| {
        Ok(EditOutcome::Removed(session.delete(AUTH_EFFECT_DENY)?))
    })?;
    Ok(match outcome {
        EditOutcome::Removed(n) => n,
        _ => 0,
    })
}

/// 撤销：先删 allow（一次编辑会话），再落 deny（另一次编辑会话）
///
/// 两步之间没有跨步骤事务——与现有 `AuthPolicyStore::revoke` 的边界一致。
pub(super) fn apply_revoke(
    ledger: &dyn AuthLedger,
    owner: &str,
    resource: AuthResource,
    target: &str,
) -> Result<usize, ProbeError> {
    let removed = ledger.edit_records(owner, resource, target, &mut |session| {
        Ok(EditOutcome::Removed(session.delete(AUTH_EFFECT_ALLOW)?))
    })?;
    let removed = match removed {
        EditOutcome::Removed(n) => n,
        _ => 0,
    };
    apply_deny(ledger, owner, resource, target, AuthRecordSource::UserDeny)?;
    Ok(removed)
}

/// 只执行 revoke 的第一步（用于证明中途失败时的既有部分状态）
pub(super) fn apply_revoke_delete_only(
    ledger: &dyn AuthLedger,
    owner: &str,
    resource: AuthResource,
    target: &str,
) -> Result<usize, ProbeError> {
    let outcome = ledger.edit_records(owner, resource, target, &mut |session| {
        Ok(EditOutcome::Removed(session.delete(AUTH_EFFECT_ALLOW)?))
    })?;
    Ok(match outcome {
        EditOutcome::Removed(n) => n,
        _ => 0,
    })
}

/// 清空 owner 的授权记录与策略
pub(super) fn apply_purge(
    ledger: &dyn AuthLedger,
    owner: &str,
) -> Result<(usize, usize), ProbeError> {
    ledger.purge(owner)
}

/// 策略读模型：缺行 / 非法值回落 default（与 `AuthStrategy::parse` 同向）
pub(super) fn read_overview(
    ledger: &dyn AuthLedger,
    owner: &str,
) -> Result<(Vec<(String, String)>, Vec<LedgerRow>), ProbeError> {
    let mut strategies = Vec::new();
    for resource in AuthResource::ALL {
        let raw = ledger.read_strategy(owner, resource)?;
        let strategy = raw
            .as_deref()
            .map(AuthStrategy::parse)
            .unwrap_or(AuthStrategy::Default);
        strategies.push((resource.as_str().to_string(), strategy.as_str().to_string()));
    }
    Ok((strategies, ledger.overview_records(owner)?))
}

/// `ops` 列解析：坏 JSON 在现有实现里是 `AppError::Internal`（不是 Serialization）
fn parse_ops(raw: &str, owner: &str, row_id: i64) -> Result<Vec<String>, ProbeError> {
    serde_json::from_str(raw).map_err(|e| {
        ProbeError::Internal(format!(
            "授权记录 ops 列不是合法 JSON 数组（plugin_id={owner}, record_id={row_id}）: {e}"
        ))
    })
}

// ==================== 内存账本 ====================

struct MemoryRow {
    id: i64,
    owner: String,
    resource: String,
    target: String,
    effect: String,
    ops: Vec<String>,
    prefix_match: bool,
    source: String,
    created_at: i64,
}

impl MemoryRow {
    fn to_ledger(&self) -> LedgerRow {
        LedgerRow {
            id: self.id,
            target: self.target.clone(),
            effect: self.effect.clone(),
            ops: self.ops.clone(),
            prefix_match: self.prefix_match,
            source: self.source.clone(),
            created_at: self.created_at,
        }
    }
}

#[derive(Default)]
struct MemoryLedgerState {
    strategies: HashMap<(String, String), String>,
    records: Vec<MemoryRow>,
    next_id: i64,
}

pub(super) struct MemoryLedger {
    state: Mutex<MemoryLedgerState>,
    /// 编辑会话次数（证明 revoke = 两次独立会话，而不是一次跨步骤事务）
    edit_sessions: AtomicUsize,
}

impl MemoryLedger {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(MemoryLedgerState {
                strategies: HashMap::new(),
                records: Vec::new(),
                next_id: 1,
            }),
            edit_sessions: AtomicUsize::new(0),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, MemoryLedgerState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct MemorySession<'a> {
    state: &'a mut MemoryLedgerState,
    owner: &'a str,
    resource: AuthResource,
    target: &'a str,
}

impl AuthRecordEdit for MemorySession<'_> {
    fn read(&mut self, effect: &str) -> Result<Option<LedgerRow>, ProbeError> {
        Ok(self
            .state
            .records
            .iter()
            .find(|row| {
                row.owner == self.owner
                    && row.resource == self.resource.as_str()
                    && row.target == self.target
                    && row.effect == effect
            })
            .map(MemoryRow::to_ledger))
    }

    fn count_all(&mut self) -> Result<usize, ProbeError> {
        Ok(self
            .state
            .records
            .iter()
            .filter(|row| row.owner == self.owner && row.resource == self.resource.as_str())
            .count())
    }

    fn insert(
        &mut self,
        effect: &str,
        ops: &[String],
        prefix_match: bool,
        source: &str,
        created_at: i64,
    ) -> Result<i64, ProbeError> {
        let id = self.state.next_id;
        self.state.next_id += 1;
        self.state.records.push(MemoryRow {
            id,
            owner: self.owner.to_string(),
            resource: self.resource.as_str().to_string(),
            target: self.target.to_string(),
            effect: effect.to_string(),
            ops: ops.to_vec(),
            prefix_match,
            source: source.to_string(),
            created_at,
        });
        Ok(id)
    }

    fn update(&mut self, row: &LedgerRow) -> Result<(), ProbeError> {
        let stored = self
            .state
            .records
            .iter_mut()
            .find(|stored| stored.id == row.id)
            .ok_or_else(|| {
                ProbeError::Internal(format!(
                    "probe: ledger row {} disappeared during edit session",
                    row.id
                ))
            })?;
        stored.ops = row.ops.clone();
        stored.source = row.source.clone();
        stored.created_at = row.created_at;
        Ok(())
    }

    fn delete(&mut self, effect: &str) -> Result<usize, ProbeError> {
        let before = self.state.records.len();
        self.state.records.retain(|row| {
            !(row.owner == self.owner
                && row.resource == self.resource.as_str()
                && row.target == self.target
                && row.effect == effect)
        });
        Ok(before - self.state.records.len())
    }
}

impl AuthLedger for MemoryLedger {
    fn read_strategy(
        &self,
        owner: &str,
        resource: AuthResource,
    ) -> Result<Option<String>, ProbeError> {
        Ok(self
            .lock_state()
            .strategies
            .get(&(owner.to_string(), resource.as_str().to_string()))
            .cloned())
    }

    fn write_strategy(
        &self,
        owner: &str,
        resource: AuthResource,
        value: &str,
    ) -> Result<(), ProbeError> {
        self.lock_state().strategies.insert(
            (owner.to_string(), resource.as_str().to_string()),
            value.to_string(),
        );
        Ok(())
    }

    fn records_for_match(
        &self,
        owner: &str,
        resource: AuthResource,
    ) -> Result<Vec<LedgerRow>, ProbeError> {
        let state = self.lock_state();
        let mut rows: Vec<LedgerRow> = state
            .records
            .iter()
            .filter(|row| row.owner == owner && row.resource == resource.as_str())
            .map(MemoryRow::to_ledger)
            .collect();
        rows.sort_by(|a, b| (&a.effect, &a.target).cmp(&(&b.effect, &b.target)));
        Ok(rows)
    }

    fn overview_records(&self, owner: &str) -> Result<Vec<LedgerRow>, ProbeError> {
        let state = self.lock_state();
        // 读模型排序按 (resource, created_at, id)；`LedgerRow` 不带 resource，
        // 故按 `AuthResource::ALL` 分区收集后拼接，保持与 SQL 同一顺序。
        let mut out = Vec::with_capacity(state.records.len());
        for resource in AuthResource::ALL {
            let mut part: Vec<LedgerRow> = state
                .records
                .iter()
                .filter(|row| row.owner == owner && row.resource == resource.as_str())
                .map(MemoryRow::to_ledger)
                .collect();
            part.sort_by_key(|row| (row.created_at, row.id));
            out.extend(part);
        }
        Ok(out)
    }

    fn edit_records(
        &self,
        owner: &str,
        resource: AuthResource,
        target: &str,
        edit: &mut dyn FnMut(&mut dyn AuthRecordEdit) -> Result<EditOutcome, ProbeError>,
    ) -> Result<EditOutcome, ProbeError> {
        self.edit_sessions.fetch_add(1, Ordering::SeqCst);
        let mut state = self.lock_state();
        let mut session = MemorySession {
            state: &mut state,
            owner,
            resource,
            target,
        };
        edit(&mut session)
    }

    fn purge(&self, owner: &str) -> Result<(usize, usize), ProbeError> {
        let mut state = self.lock_state();
        let before = state.records.len();
        state.records.retain(|row| row.owner != owner);
        let records = before - state.records.len();
        let policies_before = state.strategies.len();
        state
            .strategies
            .retain(|(row_owner, _), _| row_owner != owner);
        let policies = policies_before - state.strategies.len();
        Ok((records, policies))
    }
}

// ==================== 真实 SQLite 账本 ====================

fn db_err(err: rusqlite::Error) -> ProbeError {
    ProbeError::Database(err.to_string())
}

struct SqliteLedger {
    db: Arc<Mutex<wasmnest_host_sqlite::Database>>,
    /// 编辑会话次数（证明 revoke = 两次独立会话）
    edit_sessions: AtomicUsize,
}

impl SqliteLedger {
    fn new(db: wasmnest_host_sqlite::Database) -> Self {
        Self {
            db: Arc::new(Mutex::new(db)),
            edit_sessions: AtomicUsize::new(0),
        }
    }

    fn lock_db(&self) -> std::sync::MutexGuard<'_, wasmnest_host_sqlite::Database> {
        self.db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct SqliteSession<'a> {
    conn: &'a rusqlite::Connection,
    owner: &'a str,
    resource: AuthResource,
    target: &'a str,
}

impl AuthRecordEdit for SqliteSession<'_> {
    fn read(&mut self, effect: &str) -> Result<Option<LedgerRow>, ProbeError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, target, effect, ops, prefix_match, source, created_at \
                 FROM plugin_auth_records \
                 WHERE plugin_id = ?1 AND resource = ?2 AND target = ?3 AND effect = ?4",
            )
            .map_err(db_err)?;
        let row = stmt.query_row(
            rusqlite::params![self.owner, self.resource.as_str(), self.target, effect],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        );
        match row {
            Ok((id, target, effect, ops_raw, prefix_match, source, created_at)) => {
                Ok(Some(LedgerRow {
                    id,
                    target,
                    effect,
                    ops: parse_ops(&ops_raw, self.owner, id)?,
                    prefix_match: prefix_match != 0,
                    source,
                    created_at,
                }))
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(db_err(e)),
        }
    }

    fn count_all(&mut self) -> Result<usize, ProbeError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM plugin_auth_records \
                 WHERE plugin_id = ?1 AND resource = ?2",
                rusqlite::params![self.owner, self.resource.as_str()],
                |row| row.get(0),
            )
            .map_err(db_err)?;
        Ok(count as usize)
    }

    fn insert(
        &mut self,
        effect: &str,
        ops: &[String],
        prefix_match: bool,
        source: &str,
        created_at: i64,
    ) -> Result<i64, ProbeError> {
        let ops =
            serde_json::to_string(ops).map_err(|e| ProbeError::Serialization(e.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO plugin_auth_records \
                 (plugin_id, resource, target, effect, ops, prefix_match, source, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    self.owner,
                    self.resource.as_str(),
                    self.target,
                    effect,
                    ops,
                    if prefix_match { 1i64 } else { 0i64 },
                    source,
                    created_at
                ],
            )
            .map_err(db_err)?;
        Ok(self.conn.last_insert_rowid())
    }

    fn update(&mut self, row: &LedgerRow) -> Result<(), ProbeError> {
        let ops = serde_json::to_string(&row.ops)
            .map_err(|e| ProbeError::Serialization(e.to_string()))?;
        let updated = self
            .conn
            .execute(
                "UPDATE plugin_auth_records SET ops = ?1, source = ?2, created_at = ?3 \
                 WHERE id = ?4",
                rusqlite::params![ops, row.source, row.created_at, row.id],
            )
            .map_err(db_err)?;
        if updated == 0 {
            return Err(ProbeError::Internal(format!(
                "probe: ledger row {} disappeared during edit session",
                row.id
            )));
        }
        Ok(())
    }

    fn delete(&mut self, effect: &str) -> Result<usize, ProbeError> {
        self.conn
            .execute(
                "DELETE FROM plugin_auth_records \
                 WHERE plugin_id = ?1 AND resource = ?2 AND target = ?3 AND effect = ?4",
                rusqlite::params![self.owner, self.resource.as_str(), self.target, effect],
            )
            .map_err(db_err)
    }
}

impl AuthLedger for SqliteLedger {
    fn read_strategy(
        &self,
        owner: &str,
        resource: AuthResource,
    ) -> Result<Option<String>, ProbeError> {
        let db = self.lock_db();
        let raw = db.conn().query_row(
            "SELECT strategy FROM plugin_auth_policies WHERE plugin_id = ?1 AND resource = ?2",
            rusqlite::params![owner, resource.as_str()],
            |row| row.get::<_, String>(0),
        );
        match raw {
            Ok(value) => Ok(Some(value)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(db_err(e)),
        }
    }

    fn write_strategy(
        &self,
        owner: &str,
        resource: AuthResource,
        value: &str,
    ) -> Result<(), ProbeError> {
        let db = self.lock_db();
        db.conn()
            .execute(
                "INSERT INTO plugin_auth_policies (plugin_id, resource, strategy, updated_at) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(plugin_id, resource) DO UPDATE SET strategy = ?3, updated_at = ?4",
                rusqlite::params![
                    owner,
                    resource.as_str(),
                    value,
                    chrono::Utc::now().timestamp_millis()
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }

    fn records_for_match(
        &self,
        owner: &str,
        resource: AuthResource,
    ) -> Result<Vec<LedgerRow>, ProbeError> {
        let db = self.lock_db();
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, target, effect, ops, prefix_match, source, created_at \
                 FROM plugin_auth_records \
                 WHERE plugin_id = ?1 AND resource = ?2 ORDER BY effect, target",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params![owner, resource.as_str()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, target, effect, ops_raw, prefix_match, source, created_at) =
                row.map_err(db_err)?;
            out.push(LedgerRow {
                id,
                target,
                effect,
                ops: parse_ops(&ops_raw, owner, id)?,
                prefix_match: prefix_match != 0,
                source,
                created_at,
            });
        }
        Ok(out)
    }

    fn overview_records(&self, owner: &str) -> Result<Vec<LedgerRow>, ProbeError> {
        let db = self.lock_db();
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, target, effect, ops, prefix_match, source, created_at \
                 FROM plugin_auth_records WHERE plugin_id = ?1 \
                 ORDER BY resource, created_at, id",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params![owner], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, target, effect, ops_raw, prefix_match, source, created_at) =
                row.map_err(db_err)?;
            out.push(LedgerRow {
                id,
                target,
                effect,
                ops: parse_ops(&ops_raw, owner, id)?,
                prefix_match: prefix_match != 0,
                source,
                created_at,
            });
        }
        Ok(out)
    }

    fn edit_records(
        &self,
        owner: &str,
        resource: AuthResource,
        target: &str,
        edit: &mut dyn FnMut(&mut dyn AuthRecordEdit) -> Result<EditOutcome, ProbeError>,
    ) -> Result<EditOutcome, ProbeError> {
        self.edit_sessions.fetch_add(1, Ordering::SeqCst);
        let db = self.lock_db();
        let mut session = SqliteSession {
            conn: db.conn(),
            owner,
            resource,
            target,
        };
        edit(&mut session)
    }

    fn purge(&self, owner: &str) -> Result<(usize, usize), ProbeError> {
        // 与现有 purge_plugin 同形：一次锁内两条 delete（各自 autocommit），
        // 不显式开事务——迁移不得悄悄升级事务边界。
        let db = self.lock_db();
        let records = db
            .conn()
            .execute(
                "DELETE FROM plugin_auth_records WHERE plugin_id = ?1",
                rusqlite::params![owner],
            )
            .map_err(db_err)?;
        let policies = db
            .conn()
            .execute(
                "DELETE FROM plugin_auth_policies WHERE plugin_id = ?1",
                rusqlite::params![owner],
            )
            .map_err(db_err)?;
        Ok((records, policies))
    }
}

// ==================== 与真实 AuthPolicyStore 对账 ====================

use crate::security::auth_policy::AuthPolicyStore;

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("probe runtime")
        .block_on(future)
}

fn real_store(db: wasmnest_host_sqlite::Database) -> AuthPolicyStore {
    AuthPolicyStore::with_ledger(Arc::new(wasmnest_host_sqlite::SqliteAuthLedger::new(
        Arc::new(Mutex::new(db)),
    )))
}

/// 行状态投影（忽略 `created_at`；时间戳由各实现取实时钟，不参与状态对账）
type RowState = (i64, String, String, Vec<String>, bool, String);

fn real_state(store: &AuthPolicyStore, owner: &str) -> Vec<RowState> {
    let overview = block_on(store.overview(owner, "probe", Vec::new())).expect("real overview");
    let mut rows: Vec<RowState> = overview
        .records
        .into_iter()
        .map(|row| {
            (
                row.id,
                row.target,
                row.effect,
                row.ops,
                row.prefix_match,
                row.source,
            )
        })
        .collect();
    rows.sort_by_key(|row| row.0);
    rows
}

fn ledger_state(ledger: &dyn AuthLedger, owner: &str) -> Vec<RowState> {
    let mut rows: Vec<RowState> = ledger
        .overview_records(owner)
        .expect("probe overview records")
        .into_iter()
        .map(|row| {
            (
                row.id,
                row.target,
                row.effect,
                row.ops,
                row.prefix_match,
                row.source,
            )
        })
        .collect();
    rows.sort_by_key(|row| row.0);
    rows
}

fn real_match(
    store: &AuthPolicyStore,
    owner: &str,
    resource: AuthResource,
) -> Vec<(String, String, Vec<String>, bool)> {
    block_on(store.records_for_match(owner, resource))
        .expect("real records_for_match")
        .into_iter()
        .map(|row| (row.target, row.effect, row.ops, row.prefix_match))
        .collect()
}

fn ledger_match(
    ledger: &dyn AuthLedger,
    owner: &str,
    resource: AuthResource,
) -> Vec<(String, String, Vec<String>, bool)> {
    ledger
        .records_for_match(owner, resource)
        .expect("probe records_for_match")
        .into_iter()
        .map(|row| (row.target, row.effect, row.ops, row.prefix_match))
        .collect()
}

fn seed_row(
    db: &wasmnest_host_sqlite::Database,
    id: i64,
    owner: &str,
    resource: AuthResource,
    target: &str,
    effect: &str,
    ops: &str,
    source: &str,
    created_at: i64,
) {
    db.conn()
        .execute(
            "INSERT INTO plugin_auth_records \
             (id, plugin_id, resource, target, effect, ops, prefix_match, source, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8)",
            rusqlite::params![
                id,
                owner,
                resource.as_str(),
                target,
                effect,
                ops,
                source,
                created_at
            ],
        )
        .expect("seed auth record");
}

#[test]
fn policy_sequence_matches_real_store() {
    let real_db = memory_db();
    let probe_db = memory_db();
    let store = real_store(real_db);
    let ledger = SqliteLedger::new(probe_db);

    // 同一序列分别走真实 store 与探针账本
    block_on(store.set_strategy("owner", AuthResource::Fs, AuthStrategy::AlwaysAsk))
        .expect("real strategy");
    ledger
        .write_strategy("owner", AuthResource::Fs, "always_ask")
        .expect("probe strategy");

    block_on(store.grant(
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        &["read".to_string()],
        AuthRecordSource::User,
    ))
    .expect("real grant a/read");
    apply_grant(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        &["read".to_string()],
        AuthRecordSource::User,
    )
    .expect("probe grant a/read");

    block_on(store.grant(
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        &["write".to_string()],
        AuthRecordSource::AlwaysAllow,
    ))
    .expect("real grant a/write");
    apply_grant(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        &["write".to_string()],
        AuthRecordSource::AlwaysAllow,
    )
    .expect("probe grant a/write");

    block_on(store.grant(
        "owner",
        AuthResource::Fs,
        "/tmp/b",
        &["read".to_string()],
        AuthRecordSource::AlwaysAllow,
    ))
    .expect("real grant b");
    apply_grant(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/b",
        &["read".to_string()],
        AuthRecordSource::AlwaysAllow,
    )
    .expect("probe grant b");

    block_on(store.deny(
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        AuthRecordSource::UserDeny,
    ))
    .expect("real deny a");
    apply_deny(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        AuthRecordSource::UserDeny,
    )
    .expect("probe deny a");

    block_on(store.grant(
        "owner",
        AuthResource::Network,
        "https://example.com",
        &[],
        AuthRecordSource::Service,
    ))
    .expect("real grant network");
    apply_grant(
        &ledger,
        "owner",
        AuthResource::Network,
        "https://example.com",
        &[],
        AuthRecordSource::Service,
    )
    .expect("probe grant network");

    assert_eq!(ledger_state(&ledger, "owner"), real_state(&store, "owner"));
    assert_eq!(
        ledger_match(&ledger, "owner", AuthResource::Fs),
        real_match(&store, "owner", AuthResource::Fs)
    );
    assert_eq!(
        ledger_match(&ledger, "owner", AuthResource::Network),
        real_match(&store, "owner", AuthResource::Network)
    );

    let (probe_strategies, _) = read_overview(&ledger, "owner").expect("probe strategies");
    assert_eq!(
        probe_strategies,
        vec![
            ("fs".to_string(), "always_ask".to_string()),
            ("network".to_string(), "default".to_string()),
        ]
    );
}

#[test]
fn capacity_drops_new_target_but_merges_existing() {
    let real_db = memory_db();
    let probe_db = memory_db();
    for id in 1..=AUTH_RECORDS_CAP as i64 {
        let target = format!("/tmp/t{id:03}");
        let source = if id == 2 { "always_allow" } else { "user" };
        seed_row(
            &real_db,
            id,
            "owner",
            AuthResource::Fs,
            &target,
            AUTH_EFFECT_ALLOW,
            "[\"read\"]",
            source,
            0,
        );
        seed_row(
            &probe_db,
            id,
            "owner",
            AuthResource::Fs,
            &target,
            AUTH_EFFECT_ALLOW,
            "[\"read\"]",
            source,
            0,
        );
    }
    let store = real_store(real_db);
    let ledger = SqliteLedger::new(probe_db);

    // 新目标：真实与探针都必须 DroppedByCap，行数不增长
    let real_out = block_on(store.grant(
        "owner",
        AuthResource::Fs,
        "/tmp/new",
        &["read".to_string()],
        AuthRecordSource::User,
    ))
    .expect("real grant new");
    let probe_out = apply_grant(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/new",
        &["read".to_string()],
        AuthRecordSource::User,
    )
    .expect("probe grant new");
    assert_eq!(real_out, GrantOutcome::DroppedByCap);
    assert_eq!(probe_out, GrantOutcome::DroppedByCap);
    assert_eq!(
        ledger
            .records_for_match("owner", AuthResource::Fs)
            .expect("probe rows")
            .len(),
        AUTH_RECORDS_CAP
    );

    // 既有目标：容量已满仍可合并（不新增行）
    let real_out = block_on(store.grant(
        "owner",
        AuthResource::Fs,
        "/tmp/t001",
        &["write".to_string()],
        AuthRecordSource::AlwaysAllow,
    ))
    .expect("real grant existing");
    let probe_out = apply_grant(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/t001",
        &["write".to_string()],
        AuthRecordSource::AlwaysAllow,
    )
    .expect("probe grant existing");
    assert_eq!(real_out, GrantOutcome::Stored);
    assert_eq!(probe_out, GrantOutcome::Stored);
    assert_eq!(ledger_state(&ledger, "owner"), real_state(&store, "owner"));

    // 来源优先：既有 user 行不被 always_allow 降级
    let real_out = block_on(store.grant(
        "owner",
        AuthResource::Fs,
        "/tmp/t003",
        &["write".to_string()],
        AuthRecordSource::AlwaysAllow,
    ))
    .expect("real grant user row");
    let probe_out = apply_grant(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/t003",
        &["write".to_string()],
        AuthRecordSource::AlwaysAllow,
    )
    .expect("probe grant user row");
    assert_eq!(real_out, GrantOutcome::Stored);
    assert_eq!(probe_out, GrantOutcome::Stored);
    let state = ledger_state(&ledger, "owner");
    assert_eq!(state, real_state(&store, "owner"));
    let t003 = state
        .iter()
        .find(|row| row.1 == "/tmp/t003" && row.2 == AUTH_EFFECT_ALLOW)
        .expect("t003 allow row");
    assert_eq!(t003.5, "user", "既有 user 来源必须优先于 always_allow");
    assert_eq!(t003.3, vec!["read".to_string(), "write".to_string()]);

    // always_allow 行遇到 user 来源则升级为 user
    let real_out = block_on(store.grant(
        "owner",
        AuthResource::Fs,
        "/tmp/t002",
        &["write".to_string()],
        AuthRecordSource::User,
    ))
    .expect("real grant always_allow row");
    let probe_out = apply_grant(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/t002",
        &["write".to_string()],
        AuthRecordSource::User,
    )
    .expect("probe grant always_allow row");
    assert_eq!(real_out, GrantOutcome::Stored);
    assert_eq!(probe_out, GrantOutcome::Stored);
    let state = ledger_state(&ledger, "owner");
    assert_eq!(state, real_state(&store, "owner"));
    let t002 = state
        .iter()
        .find(|row| row.1 == "/tmp/t002" && row.2 == AUTH_EFFECT_ALLOW)
        .expect("t002 allow row");
    assert_eq!(t002.5, "user");
}

#[test]
fn deny_row_survives_grant_and_remove_deny() {
    let real_db = memory_db();
    let probe_db = memory_db();
    seed_row(
        &real_db,
        1,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        AUTH_EFFECT_ALLOW,
        "[\"read\"]",
        "user",
        1,
    );
    seed_row(
        &real_db,
        2,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        AUTH_EFFECT_DENY,
        "[]",
        "user_deny",
        2,
    );
    seed_row(
        &probe_db,
        1,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        AUTH_EFFECT_ALLOW,
        "[\"read\"]",
        "user",
        1,
    );
    seed_row(
        &probe_db,
        2,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        AUTH_EFFECT_DENY,
        "[]",
        "user_deny",
        2,
    );
    let store = real_store(real_db);
    let ledger = SqliteLedger::new(probe_db);

    // grant 不得清理同目标 deny 行（deny 优先由判定链保证）
    block_on(store.grant(
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        &["write".to_string()],
        AuthRecordSource::User,
    ))
    .expect("real grant");
    apply_grant(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        &["write".to_string()],
        AuthRecordSource::User,
    )
    .expect("probe grant");
    assert_eq!(ledger_state(&ledger, "owner"), real_state(&store, "owner"));
    let state = ledger_state(&ledger, "owner");
    let deny = state
        .iter()
        .find(|row| row.2 == AUTH_EFFECT_DENY)
        .expect("deny row must survive grant");
    assert_eq!(deny.5, "user_deny");
    assert!(deny.3.is_empty());

    // remove_deny 只删 deny，不动 allow
    let real_removed =
        block_on(store.remove_deny("owner", AuthResource::Fs, "/tmp/a")).expect("real remove_deny");
    let probe_removed =
        apply_remove_deny(&ledger, "owner", AuthResource::Fs, "/tmp/a").expect("probe remove_deny");
    assert_eq!(real_removed, 1);
    assert_eq!(probe_removed, 1);
    assert_eq!(ledger_state(&ledger, "owner"), real_state(&store, "owner"));
    assert_eq!(
        ledger_match(&ledger, "owner", AuthResource::Fs),
        real_match(&store, "owner", AuthResource::Fs)
    );
}

#[test]
fn revoke_keeps_two_step_boundary_and_purge_keeps_scope() {
    // 1) 中途只做第一步：allow 已删、deny 未落（现有两步边界的可观察状态）
    let partial_db = memory_db();
    seed_row(
        &partial_db,
        1,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        AUTH_EFFECT_ALLOW,
        "[\"read\"]",
        "user",
        1,
    );
    let partial = SqliteLedger::new(partial_db);
    apply_revoke_delete_only(&partial, "owner", AuthResource::Fs, "/tmp/a")
        .expect("delete-only revoke");
    let rows = partial.overview_records("owner").expect("partial overview");
    assert!(
        rows.iter().all(|row| row.effect != AUTH_EFFECT_ALLOW),
        "第一步后 allow 必须已删"
    );
    assert!(
        rows.iter().all(|row| row.effect != AUTH_EFFECT_DENY),
        "第二步未执行时不得凭空出现 deny"
    );

    // 2) 完整 revoke：真实与探针最终状态一致；探针恰好两次编辑会话
    let real_db = memory_db();
    let probe_db = memory_db();
    seed_row(
        &real_db,
        1,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        AUTH_EFFECT_ALLOW,
        "[\"read\"]",
        "user",
        1,
    );
    seed_row(
        &probe_db,
        1,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        AUTH_EFFECT_ALLOW,
        "[\"read\"]",
        "user",
        1,
    );
    let store = real_store(real_db);
    let ledger = SqliteLedger::new(probe_db);
    let real_removed =
        block_on(store.revoke("owner", AuthResource::Fs, "/tmp/a")).expect("real revoke");
    let probe_removed =
        apply_revoke(&ledger, "owner", AuthResource::Fs, "/tmp/a").expect("probe revoke");
    assert_eq!(real_removed, 1);
    assert_eq!(probe_removed, 1);
    assert_eq!(ledger_state(&ledger, "owner"), real_state(&store, "owner"));
    assert_eq!(
        ledger.edit_sessions.load(Ordering::SeqCst),
        2,
        "revoke 必须保持两次独立编辑会话（删 allow → 落 deny），不得合并为新事务"
    );

    // 3) purge：只清目标 owner，返回 (记录数, 策略数)，另一 owner 原样保留
    let real_db = memory_db();
    let probe_db = memory_db();
    for (id, owner, target, created_at) in [
        (1, "owner-a", "/tmp/a", 1),
        (2, "owner-a", "/tmp/b", 2),
        (3, "owner-b", "/tmp/c", 3),
    ] {
        for db in [&real_db, &probe_db] {
            seed_row(
                db,
                id,
                owner,
                AuthResource::Fs,
                target,
                AUTH_EFFECT_ALLOW,
                "[\"read\"]",
                "user",
                created_at,
            );
        }
    }
    for db in [&real_db, &probe_db] {
        db.conn()
            .execute(
                "INSERT INTO plugin_auth_policies (plugin_id, resource, strategy, updated_at) \
                 VALUES ('owner-a', 'fs', 'default', 1), ('owner-b', 'fs', 'default', 1)",
                [],
            )
            .expect("seed policies");
    }
    let store = real_store(real_db);
    let ledger = SqliteLedger::new(probe_db);
    let real_purged = block_on(store.purge_plugin("owner-a")).expect("real purge");
    let probe_purged = apply_purge(&ledger, "owner-a").expect("probe purge");
    assert_eq!(real_purged, (2, 1));
    assert_eq!(probe_purged, (2, 1));
    assert!(ledger_state(&ledger, "owner-a").is_empty());
    assert_eq!(
        ledger_state(&ledger, "owner-b"),
        real_state(&store, "owner-b")
    );
    assert_eq!(
        ledger
            .read_strategy("owner-b", AuthResource::Fs)
            .expect("strategy"),
        Some("default".to_string())
    );
}

#[test]
fn memory_and_sqlite_ledgers_match_same_policy_sequence() {
    let memory = MemoryLedger::new();
    let sqlite = SqliteLedger::new(memory_db());

    for ledger in [&memory as &dyn AuthLedger, &sqlite as &dyn AuthLedger] {
        apply_grant(
            ledger,
            "owner",
            AuthResource::Fs,
            "/tmp/a",
            &["read".to_string()],
            AuthRecordSource::User,
        )
        .expect("grant read");
        apply_grant(
            ledger,
            "owner",
            AuthResource::Fs,
            "/tmp/a",
            &["write".to_string()],
            AuthRecordSource::AlwaysAllow,
        )
        .expect("grant write");
        apply_grant(
            ledger,
            "owner",
            AuthResource::Fs,
            "/tmp/b",
            &["read".to_string()],
            AuthRecordSource::Service,
        )
        .expect("grant b");
        apply_deny(
            ledger,
            "owner",
            AuthResource::Fs,
            "/tmp/a",
            AuthRecordSource::UserDeny,
        )
        .expect("deny a");
        apply_grant(
            ledger,
            "owner",
            AuthResource::Network,
            "https://example.com",
            &[],
            AuthRecordSource::Service,
        )
        .expect("grant network");
        ledger
            .write_strategy("owner", AuthResource::Fs, "always_ask")
            .expect("strategy");
    }

    assert_eq!(
        ledger_state(&memory, "owner"),
        ledger_state(&sqlite, "owner")
    );
    assert_eq!(
        ledger_match(&memory, "owner", AuthResource::Fs),
        ledger_match(&sqlite, "owner", AuthResource::Fs)
    );
    assert_eq!(
        ledger_match(&memory, "owner", AuthResource::Network),
        ledger_match(&sqlite, "owner", AuthResource::Network)
    );
    let (memory_strategies, _) = read_overview(&memory, "owner").expect("memory overview");
    let (sqlite_strategies, _) = read_overview(&sqlite, "owner").expect("sqlite overview");
    assert_eq!(memory_strategies, sqlite_strategies);
}

#[test]
fn bad_ops_json_is_internal_class_like_existing_store() {
    let real_db = memory_db();
    let probe_db = memory_db();
    for db in [&real_db, &probe_db] {
        seed_row(
            db,
            1,
            "owner",
            AuthResource::Fs,
            "/tmp/a",
            AUTH_EFFECT_ALLOW,
            "not-json",
            "user",
            1,
        );
    }
    let store = real_store(real_db);
    let ledger = SqliteLedger::new(probe_db);

    let real_err = block_on(store.grant(
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        &["write".to_string()],
        AuthRecordSource::User,
    ))
    .expect_err("bad ops must fail");
    assert!(
        matches!(real_err, AppError::Internal(_)),
        "现有实现把坏 ops 归为 Internal: {real_err:?}"
    );

    let probe_err = apply_grant(
        &ledger,
        "owner",
        AuthResource::Fs,
        "/tmp/a",
        &["write".to_string()],
        AuthRecordSource::User,
    )
    .expect_err("bad ops must fail");
    assert_eq!(probe_err.class(), crate::port_probe::ErrorClass::Internal);
    assert_eq!(
        probe_err.class(),
        crate::port_probe::app_error_class(&real_err)
    );
}

#[test]
fn read_model_ordering_matches_existing_store() {
    let real_db = memory_db();
    let probe_db = memory_db();
    // 故意乱序插入，验证两个读面各自的稳定排序
    for (id, resource, target, effect, created_at) in [
        (1i64, AuthResource::Fs, "/tmp/a", AUTH_EFFECT_ALLOW, 30i64),
        (2, AuthResource::Fs, "/tmp/a", AUTH_EFFECT_DENY, 10),
        (3, AuthResource::Fs, "/tmp/b", AUTH_EFFECT_ALLOW, 20),
        (4, AuthResource::Network, "https://n", AUTH_EFFECT_ALLOW, 5),
    ] {
        for db in [&real_db, &probe_db] {
            seed_row(
                db, id, "owner", resource, target, effect, "[]", "user", created_at,
            );
        }
    }
    // 未知策略值回落 default（读面 fail-safe）
    for db in [&real_db, &probe_db] {
        db.conn()
            .execute(
                "INSERT INTO plugin_auth_policies (plugin_id, resource, strategy, updated_at) \
                 VALUES ('owner', 'fs', 'bogus', 1)",
                [],
            )
            .expect("seed bogus strategy");
    }
    let store = real_store(real_db);
    let ledger = SqliteLedger::new(probe_db);

    assert_eq!(
        ledger_match(&ledger, "owner", AuthResource::Fs),
        real_match(&store, "owner", AuthResource::Fs),
        "records_for_match 的 (effect, target) 顺序必须一致"
    );

    let real_overview = block_on(store.overview("owner", "probe", Vec::new())).expect("overview");
    let real_order: Vec<i64> = real_overview.records.iter().map(|row| row.id).collect();
    let probe_order: Vec<i64> = ledger
        .overview_records("owner")
        .expect("probe overview")
        .into_iter()
        .map(|row| row.id)
        .collect();
    assert_eq!(
        probe_order, real_order,
        "overview 的 (resource, created_at, id) 顺序必须一致"
    );
    assert_eq!(
        real_overview.strategies,
        vec![
            crate::security::auth_policy::ResourceStrategy {
                resource: "fs".to_string(),
                strategy: "default".to_string(),
            },
            crate::security::auth_policy::ResourceStrategy {
                resource: "network".to_string(),
                strategy: "default".to_string(),
            },
        ],
        "未知策略值必须回落 default"
    );
    let (probe_strategies, _) = read_overview(&ledger, "owner").expect("probe overview");
    assert_eq!(
        probe_strategies,
        vec![
            ("fs".to_string(), "default".to_string()),
            ("network".to_string(), "default".to_string()),
        ]
    );
}
