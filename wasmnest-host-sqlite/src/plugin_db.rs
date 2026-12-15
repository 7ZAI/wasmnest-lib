//! 插件私有库窄执行口的 SQLite 实现
//!
//! 端口 trait 在 `wasmnest_host_api_core::plugin_db`；本模块是**唯一**把
//! `rusqlite::Connection` 暴露给插件 SQL 的地方。核心只经 [`PluginDbHandle`]
//! 执行语句 / 逐行取结果，拿不到连接对象。
//!
//! ## 保留的既有可观察语义
//!
//! - 权限门不在本层（核心入口先判 `storage`）；
//! - 裸事务控制 / 文件边界语句在核心与本层各拒一次（纵深防御，错误串同源）；
//! - 参数 JSON 绑定：整数优先、非整数浮点、数组/对象序列化为 JSON 字符串、
//!   无法无损转换即报错（不静默降级）；
//! - 行投影按 SQLite 存储类型分支；BLOB → hex；非有限浮点显式字符串化；
//! - 固定 progress-handler 超时（[`PLUGIN_DB_STATEMENT_TIMEOUT_SECS`]），
//!   触发即硬中断并移除 handler；错误串自带 `database error:`（历史双前缀来源）；
//! - 单语句尾部契约：无参数 `execute` 对尾部报错（rusqlite 默认检查），
//!   参数执行 / 查询忽略尾部（与迁移前逐字一致）；
//! - `execute_batch`：逐条入口检查、同一事务顺序执行、失败回滚、影响行数饱和累加。
//!
//! ## 布局与释放
//!
//! [`SqlitePluginDbFactory`] 负责 `root/<owner>/plugin.db` 的打开与缓存；
//! 属主 ID 先做路径穿越校验（空 / `.` / `..` / 分隔符 / NUL 一律拒绝），
//! 不假设插件清单天然可信。`drop_handle` 只释放缓存的连接（不删磁盘数据）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use wasmnest_host_api_core::database::{reject_unsafe_sql, PLUGIN_DB_STATEMENT_TIMEOUT_SECS};
use wasmnest_host_api_core::plugin_db::{PluginDbFactory, PluginDbHandle};

use crate::Database;

// ==================== JSON 参数绑定 / 行投影（自 host-api-core 迁入） ====================

/// 参数无法无损绑定到 SQLite（不静默降级成 `0.0` / 空串）
#[derive(Debug)]
struct UnbindableJsonValue(&'static str);

impl std::fmt::Display for UnbindableJsonValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JSON value cannot be bound to SQLite: {}", self.0)
    }
}

impl std::error::Error for UnbindableJsonValue {}

/// 将 JSON 参数绑定到预编译语句（1-based 索引，rusqlite 真绑定，防注入）
fn bind_json_params(stmt: &mut rusqlite::Statement<'_>, params: &[Value]) -> rusqlite::Result<()> {
    for (i, p) in params.iter().enumerate() {
        let idx = i + 1;
        match p {
            Value::Null => stmt.raw_bind_parameter(idx, rusqlite::types::Null)?,
            Value::Bool(b) => stmt.raw_bind_parameter(idx, *b)?,
            Value::Number(n) => {
                if let Some(iv) = n.as_i64() {
                    stmt.raw_bind_parameter(idx, iv)?;
                } else if let Some(fv) = n.as_f64() {
                    stmt.raw_bind_parameter(idx, fv)?;
                } else {
                    return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                        UnbindableJsonValue("number out of range"),
                    )));
                }
            }
            Value::String(s) => stmt.raw_bind_parameter(idx, s.as_str())?,
            // 数组/对象 fallback：序列化为 JSON 字符串存储
            other => {
                let json = serde_json::to_string(other)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                stmt.raw_bind_parameter(idx, json)?;
            }
        }
    }
    Ok(())
}

/// 将 rusqlite 行的指定列转换为 `serde_json::Value`（按存储类型分支）
fn column_to_json(row: &rusqlite::Row<'_>, col_index: usize) -> Value {
    use rusqlite::types::ValueRef;

    match row.get_ref(col_index) {
        Ok(ValueRef::Null) => Value::Null,
        Ok(ValueRef::Integer(v)) => Value::Number(serde_json::Number::from(v)),
        Ok(ValueRef::Real(v)) => serde_json::Number::from_f64(v)
            .map(Value::Number)
            .unwrap_or_else(|| {
                let label = if v.is_infinite() {
                    if v.is_sign_positive() {
                        "Infinity"
                    } else {
                        "-Infinity"
                    }
                } else {
                    "NaN"
                };
                Value::String(label.to_string())
            }),
        Ok(ValueRef::Text(t)) => Value::String(String::from_utf8_lossy(t).into_owned()),
        Ok(ValueRef::Blob(v)) => {
            use std::fmt::Write;
            let mut hex = String::with_capacity(v.len() * 2);
            for byte in v {
                write!(hex, "{:02x}", byte).unwrap();
            }
            Value::String(hex)
        }
        // 读取失败不是可表达的值：按 NULL 处理（与既有行为同向）
        Err(_) => Value::Null,
    }
}

/// 行名清单（查询开始时冻结；列名不可读时回落 `col<n>`）
fn column_names(stmt: &rusqlite::Statement<'_>) -> Vec<String> {
    (0..stmt.column_count())
        .map(|i| {
            stmt.column_name(i)
                .map(|s| s.to_string())
                .unwrap_or_else(|_| format!("col{}", i))
        })
        .collect()
}

fn project_row(row: &rusqlite::Row<'_>, names: &[String]) -> Value {
    let mut map = serde_json::Map::with_capacity(names.len());
    for (i, col_name) in names.iter().enumerate() {
        map.insert(col_name.clone(), column_to_json(row, i));
    }
    Value::Object(map)
}

// ==================== 语句超时护栏（自 host-api-core 迁入） ====================

/// SQL 执行超时护栏：连接上安装 SQLite progress handler，运行 `f` 后（含 panic 路径）
/// 经 Drop 守卫自动移除 handler。
fn with_statement_timeout<T>(
    plugin_id: &str,
    conn: &rusqlite::Connection,
    timeout: Duration,
    f: impl FnOnce(&rusqlite::Connection) -> Result<T, String>,
) -> Result<T, String> {
    let started = Instant::now();
    let timed_out = Arc::new(AtomicBool::new(false));
    let flag = timed_out.clone();
    conn.progress_handler(
        1000,
        Some(move || {
            if started.elapsed() > timeout {
                flag.store(true, Ordering::Relaxed);
                true
            } else {
                false
            }
        }),
    );
    let _guard = ProgressHandlerGuard { conn };
    let result = f(conn);
    if timed_out.load(Ordering::Relaxed) {
        tracing::warn!(
            plugin_id = %plugin_id,
            timeout_secs = timeout.as_secs(),
            "plugin SQL statement timed out and was interrupted"
        );
        Err(format!(
            "database error: statement timed out after {}s (global limit: {}s)",
            timeout.as_secs(),
            PLUGIN_DB_STATEMENT_TIMEOUT_SECS
        ))
    } else {
        result
    }
}

/// progress handler 生命周期守卫：作用域结束（含 panic 展开）时移除 handler
struct ProgressHandlerGuard<'a> {
    conn: &'a rusqlite::Connection,
}

impl Drop for ProgressHandlerGuard<'_> {
    fn drop(&mut self) {
        self.conn.progress_handler(0, None::<fn() -> bool>);
    }
}

// ==================== 插件私有库句柄 ====================

/// SQLite 私有库句柄：一个属主一条连接（`Arc<Mutex<Database>>`）
pub struct SqlitePluginDbHandle {
    owner: String,
    db: Arc<Mutex<Database>>,
    /// 测试专用：缩短语句超时（生产恒为契约常量，端口不暴露可调项）
    #[cfg(test)]
    timeout: Duration,
}

impl SqlitePluginDbHandle {
    /// 绑定属主与连接（工厂内部使用）
    pub fn new(owner: String, db: Arc<Mutex<Database>>) -> Self {
        Self {
            owner,
            db,
            #[cfg(test)]
            timeout: Duration::from_secs(PLUGIN_DB_STATEMENT_TIMEOUT_SECS),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Database> {
        self.db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn timeout(&self) -> Duration {
        #[cfg(test)]
        {
            self.timeout
        }
        #[cfg(not(test))]
        {
            Duration::from_secs(PLUGIN_DB_STATEMENT_TIMEOUT_SECS)
        }
    }

    /// 测试专用：调小超时（验证 progress handler 硬中断与错误串）
    #[cfg(test)]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl PluginDbHandle for SqlitePluginDbHandle {
    fn execute(&self, sql: &str) -> Result<u32, String> {
        // 纵深防御：核心入口已拒过一次；实现侧再拒，任何未来调用方都绕不过
        reject_unsafe_sql(sql)?;
        let db = self.lock();
        with_statement_timeout(&self.owner, db.conn(), self.timeout(), |conn| {
            conn.execute(sql, [])
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
                .map_err(|e| e.to_string())
        })
    }

    fn execute_params(&self, sql: &str, params: &[Value]) -> Result<u32, String> {
        reject_unsafe_sql(sql)?;
        let db = self.lock();
        with_statement_timeout(&self.owner, db.conn(), self.timeout(), |conn| {
            let mut stmt = conn.prepare(sql).map_err(|e| format!("prepare: {}", e))?;
            bind_json_params(&mut stmt, params).map_err(|e| format!("bind: {}", e))?;
            stmt.raw_execute()
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
                .map_err(|e| format!("execute: {}", e))
        })
    }

    fn query(
        &self,
        sql: &str,
        on_row: &mut dyn FnMut(Value) -> Result<(), String>,
    ) -> Result<(), String> {
        reject_unsafe_sql(sql)?;
        let db = self.lock();
        with_statement_timeout(&self.owner, db.conn(), self.timeout(), |conn| {
            let mut stmt = conn.prepare(sql).map_err(|e| format!("prepare: {}", e))?;
            let names = column_names(&stmt);
            let mut rows = stmt.query([]).map_err(|e| format!("query_map: {}", e))?;
            while let Some(row) = rows.next().map_err(|e| format!("row: {}", e))? {
                on_row(project_row(row, &names))?;
            }
            Ok(())
        })
    }

    fn query_params(
        &self,
        sql: &str,
        params: &[Value],
        on_row: &mut dyn FnMut(Value) -> Result<(), String>,
    ) -> Result<(), String> {
        reject_unsafe_sql(sql)?;
        let db = self.lock();
        with_statement_timeout(&self.owner, db.conn(), self.timeout(), |conn| {
            let mut stmt = conn.prepare(sql).map_err(|e| format!("prepare: {}", e))?;
            bind_json_params(&mut stmt, params).map_err(|e| format!("bind: {}", e))?;
            let names = column_names(&stmt);
            let mut rows = stmt.raw_query();
            while let Some(row) = rows.next().map_err(|e| format!("next: {}", e))? {
                on_row(project_row(row, &names))?;
            }
            Ok(())
        })
    }

    fn execute_batch(&self, sqls: &[String]) -> Result<u32, String> {
        for sql in sqls {
            reject_unsafe_sql(sql)?;
        }
        let db = self.lock();
        with_statement_timeout(&self.owner, db.conn(), self.timeout(), |conn| {
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| format!("begin transaction: {}", e))?;
            let mut total_affected: u32 = 0;
            for sql in sqls {
                let affected = tx
                    .execute(sql.as_str(), [])
                    .map_err(|e| format!("execute '{}': {}", sql, e))?;
                let affected = u32::try_from(affected).unwrap_or(u32::MAX);
                total_affected = total_affected.checked_add(affected).ok_or_else(|| {
                    "database error: execute-batch affected row count overflow".to_string()
                })?;
            }
            tx.commit()
                .map_err(|e| format!("commit transaction: {}", e))?;
            Ok(total_affected)
        })
    }
}

// ==================== 工厂（布局 / 缓存 / 校验） ====================

/// SQLite 私有库工厂：`root/<owner>/plugin.db`，每属主一条缓存连接
#[derive(Default)]
pub struct SqlitePluginDbFactory {
    handles: Mutex<HashMap<String, Arc<dyn PluginDbHandle>>>,
}

impl SqlitePluginDbFactory {
    /// 空工厂（首次 `open` 时懒创建）
    pub fn new() -> Self {
        Self::default()
    }

    /// 属主 ID 的路径穿越校验（空 / `.` / `..` / 分隔符 / NUL 一律拒绝）
    fn safe_plugin_dir(root: &Path, owner: &str) -> Result<PathBuf, String> {
        if owner.is_empty()
            || owner == "."
            || owner == ".."
            || owner.contains('/')
            || owner.contains('\\')
            || owner.contains('\0')
        {
            return Err(format!("invalid plugin id for private database: {owner:?}"));
        }
        Ok(root.join(owner))
    }
}

impl PluginDbFactory for SqlitePluginDbFactory {
    fn open(&self, owner: &str, root: &Path) -> Result<Arc<dyn PluginDbHandle>, String> {
        // 快速路径：已缓存
        if let Some(handle) = self
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(owner)
        {
            return Ok(handle.clone());
        }

        let plugin_dir = Self::safe_plugin_dir(root, owner)?;
        if !plugin_dir.exists() {
            std::fs::create_dir_all(&plugin_dir).map_err(|e| {
                format!(
                    "Failed to create plugin data dir '{}': {}",
                    plugin_dir.display(),
                    e
                )
            })?;
        }
        let db_path = plugin_dir.join("plugin.db");
        let db = Database::new(&db_path).map_err(|e| e.to_string())?;
        let handle: Arc<dyn PluginDbHandle> = Arc::new(SqlitePluginDbHandle::new(
            owner.to_string(),
            Arc::new(Mutex::new(db)),
        ));

        let mut handles = self
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // 双重检查：另一个线程可能已插入
        if let Some(existing) = handles.get(owner) {
            return Ok(existing.clone());
        }
        handles.insert(owner.to_string(), handle.clone());
        tracing::info!(plugin_id = %owner, path = %db_path.display(), "Plugin database created/opened");
        Ok(handle)
    }

    fn drop_handle(&self, owner: &str) {
        let dropped = self
            .handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(owner)
            .is_some();
        if dropped {
            tracing::debug!(plugin_id = %owner, "Plugin database connection dropped");
        }
    }
}

#[cfg(test)]
mod tests;
