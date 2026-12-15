//! 授权账本的 SQLite 实现
//!
//! 端口定义在 `wasmnest-host-api-core::auth`；本模块只做「受约束的行存取」：
//! 按属主分区的行读取、单目标行级编辑会话、清空。容量 / 来源优先 / ops 合并 /
//! deny 优先 / revoke 两步边界全部由核心决定——这里不认识它们。
//!
//! ## 事务边界（与迁移前逐字一致）
//!
//! - `edit_records` 持一次锁，回调内的多条语句各走 autocommit（同迁移前
//!   `grant`/`deny` 的单锁多语句）；
//! - `purge` 在一次锁内顺序执行两条 delete，**不**显式开事务；
//! - `revoke` 由核心调用两次 `edit_records`，两步之间无跨步骤事务。

use std::sync::{Arc, Mutex};

use rusqlite::OptionalExtension;
use wasmnest_host_api_core::auth::{
    AuthLedger, AuthRecordEdit, EditOutcome, LedgerError, LedgerRow,
};

use crate::Database;

/// `plugin_auth_policies` / `plugin_auth_records` 的 SQLite 账本
pub struct SqliteAuthLedger {
    db: Arc<Mutex<Database>>,
}

impl SqliteAuthLedger {
    /// 绑定宿主主库连接（与核心共用同一个 `Arc`，锁即同一把）
    pub fn new(db: Arc<Mutex<Database>>) -> Self {
        Self { db }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Database> {
        self.db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// `ops` 列 → `Vec<String>`（坏 JSON 属数据损坏，不是数据库故障）
fn parse_ops(raw: &str, owner: &str, row_id: i64) -> Result<Vec<String>, LedgerError> {
    serde_json::from_str(raw).map_err(|e| {
        LedgerError::Internal(format!(
            "授权记录 ops 列不是合法 JSON 数组（plugin_id={owner}, record_id={row_id}）: {e}"
        ))
    })
}

/// 行投影（列序与两条读语句一致）
fn row_from(
    row: &rusqlite::Row<'_>,
    owner: &str,
) -> rusqlite::Result<(i64, String, String, String, i64, String, i64)> {
    let id: i64 = row.get(0)?;
    let target: String = row.get(1)?;
    let effect: String = row.get(2)?;
    let ops: String = row.get(3)?;
    let prefix_match: i64 = row.get(4)?;
    let source: String = row.get(5)?;
    let created_at: i64 = row.get(6)?;
    let _ = owner;
    Ok((id, target, effect, ops, prefix_match, source, created_at))
}

fn to_ledger(
    raw: (i64, String, String, String, i64, String, i64),
    owner: &str,
) -> Result<LedgerRow, LedgerError> {
    let (id, target, effect, ops, prefix_match, source, created_at) = raw;
    Ok(LedgerRow {
        id,
        target,
        effect,
        ops: parse_ops(&ops, owner, id)?,
        prefix_match: prefix_match != 0,
        source,
        created_at,
    })
}

impl AuthLedger for SqliteAuthLedger {
    fn read_strategy(&self, owner: &str, resource: &str) -> Result<Option<String>, LedgerError> {
        let db = self.lock();
        db.conn()
            .query_row(
                "SELECT strategy FROM plugin_auth_policies WHERE plugin_id = ?1 AND resource = ?2",
                rusqlite::params![owner, resource],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| LedgerError::Database(e.to_string()))
    }

    fn write_strategy(&self, owner: &str, resource: &str, value: &str) -> Result<(), LedgerError> {
        let db = self.lock();
        let now = chrono::Utc::now().timestamp_millis();
        db.conn()
            .execute(
                "INSERT INTO plugin_auth_policies (plugin_id, resource, strategy, updated_at) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(plugin_id, resource) DO UPDATE SET strategy = ?3, updated_at = ?4",
                rusqlite::params![owner, resource, value, now],
            )
            .map(|_| ())
            .map_err(|e| LedgerError::Database(e.to_string()))
    }

    fn records_for_match(
        &self,
        owner: &str,
        resource: &str,
    ) -> Result<Vec<LedgerRow>, LedgerError> {
        let db = self.lock();
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, target, effect, ops, prefix_match, source, created_at \
                 FROM plugin_auth_records WHERE plugin_id = ?1 AND resource = ?2 \
                 ORDER BY effect, target",
            )
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params![owner, resource], |row| {
                row_from(row, owner)
            })
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row.map_err(|e| LedgerError::Database(e.to_string()))?;
            out.push(to_ledger(raw, owner)?);
        }
        Ok(out)
    }

    fn overview_records(&self, owner: &str) -> Result<Vec<(String, LedgerRow)>, LedgerError> {
        let db = self.lock();
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, target, effect, ops, prefix_match, source, created_at, resource \
                 FROM plugin_auth_records WHERE plugin_id = ?1 \
                 ORDER BY resource, created_at, id",
            )
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params![owner], |row| {
                let resource: String = row.get(7)?;
                Ok((resource, row_from(row, owner)?))
            })
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (resource, raw) = row.map_err(|e| LedgerError::Database(e.to_string()))?;
            out.push((resource, to_ledger(raw, owner)?));
        }
        Ok(out)
    }

    fn edit_records(
        &self,
        owner: &str,
        resource: &str,
        target: &str,
        edit: &mut dyn FnMut(&mut dyn AuthRecordEdit) -> Result<EditOutcome, LedgerError>,
    ) -> Result<EditOutcome, LedgerError> {
        // 一次持锁会话：回调恰好执行一次，期间不释放锁（并发同一目标串行化）
        let db = self.lock();
        let mut session = SqliteEditSession {
            conn: db.conn(),
            owner,
            resource,
            target,
        };
        edit(&mut session)
    }

    fn purge(&self, owner: &str) -> Result<(usize, usize), LedgerError> {
        let db = self.lock();
        let records = db
            .conn()
            .execute(
                "DELETE FROM plugin_auth_records WHERE plugin_id = ?1",
                rusqlite::params![owner],
            )
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        let policies = db
            .conn()
            .execute(
                "DELETE FROM plugin_auth_policies WHERE plugin_id = ?1",
                rusqlite::params![owner],
            )
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok((records, policies))
    }
}

/// 单目标行级编辑会话（持连接引用，生命周期 = 一次 `edit_records` 调用）
struct SqliteEditSession<'a> {
    conn: &'a rusqlite::Connection,
    owner: &'a str,
    resource: &'a str,
    target: &'a str,
}

impl AuthRecordEdit for SqliteEditSession<'_> {
    fn read(&mut self, effect: &str) -> Result<Option<LedgerRow>, LedgerError> {
        let raw = self
            .conn
            .query_row(
                "SELECT id, target, effect, ops, prefix_match, source, created_at \
                 FROM plugin_auth_records \
                 WHERE plugin_id = ?1 AND resource = ?2 AND target = ?3 AND effect = ?4",
                rusqlite::params![self.owner, self.resource, self.target, effect],
                |row| row_from(row, self.owner),
            )
            .optional()
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        match raw {
            Some(raw) => Ok(Some(to_ledger(raw, self.owner)?)),
            None => Ok(None),
        }
    }

    fn count_all(&mut self) -> Result<usize, LedgerError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM plugin_auth_records WHERE plugin_id = ?1 AND resource = ?2",
                rusqlite::params![self.owner, self.resource],
                |row| row.get(0),
            )
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(count as usize)
    }

    fn insert(
        &mut self,
        effect: &str,
        ops: &[String],
        prefix_match: bool,
        source: &str,
        created_at: i64,
    ) -> Result<i64, LedgerError> {
        let ops_json = serde_json::to_string(ops)
            .map_err(|e| LedgerError::Internal(format!("ops 序列化失败: {e}")))?;
        self.conn
            .execute(
                "INSERT INTO plugin_auth_records \
                   (plugin_id, resource, target, effect, ops, prefix_match, source, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    self.owner,
                    self.resource,
                    self.target,
                    effect,
                    ops_json,
                    i64::from(prefix_match),
                    source,
                    created_at
                ],
            )
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(self.conn.last_insert_rowid())
    }

    fn update(&mut self, row: &LedgerRow) -> Result<(), LedgerError> {
        let ops_json = serde_json::to_string(&row.ops)
            .map_err(|e| LedgerError::Internal(format!("ops 序列化失败: {e}")))?;
        self.conn
            .execute(
                "UPDATE plugin_auth_records SET ops = ?1, source = ?2, created_at = ?3 \
                 WHERE id = ?4",
                rusqlite::params![ops_json, row.source, row.created_at, row.id],
            )
            .map(|_| ())
            .map_err(|e| LedgerError::Database(e.to_string()))
    }

    fn delete(&mut self, effect: &str) -> Result<usize, LedgerError> {
        self.conn
            .execute(
                "DELETE FROM plugin_auth_records \
                 WHERE plugin_id = ?1 AND resource = ?2 AND target = ?3 AND effect = ?4",
                rusqlite::params![self.owner, self.resource, self.target, effect],
            )
            .map_err(|e| LedgerError::Database(e.to_string()))
    }
}
