//! `host-plugin-database`（插件私有库 5 原语）的**纯护栏**层
//!
//! 2026-12-08：SQL 执行本体（连接、参数绑定、行投影、progress-handler
//! 超时、事务、单语句尾部契约）迁入 `wasmnest-host-sqlite::plugin_db`——它是
//! 唯一持有 `rusqlite` 的实现方。本层只留**与 SQLite 无关**的机制代码：
//!
//! - 参数 / 批次 JSON 解析（错误文案是 guest 可见契约的一部分）；
//! - 裸事务控制拒绝、文件边界语句拒绝（文本层，两实现共用）；
//! - 结果集行数 / 字节上限（逐行累加，调用方正从窄端口逐行取结果）。
//!
//! 权限门仍在核心五原语入口（`wasm-core::host_api::database`），不因执行迁移而放宽。
//!
//! ## 错误文本纪律
//!
//! guest 可见错误文本逐字保留：权限拒绝文案经 `PermissionGate::deny_error` 由
//! 各端传入；执行失败统一包 `database error: {e}`。护栏函数自身返回的串也带
//! `database error:`（历史双前缀的来源），迁移期不得「顺手统一」。

pub use crate::gate::PermissionGate;

// ==================== 执行护栏常量（真源已上移契约仓，本处保旧路径） ====================
//
// 2026-11-08（P0 默认形态依赖边界）：真源迁 `wasmnest-contract`——这四个常量不含机制
// 实现、不含平台判断，却把「叶子地基 `wasmnest-base`」反向拖进本实现层。本模块只做
// re-export，保 `wasmnest_host_api_core::database::*` 既有导入路径。

pub use wasmnest_contract::{
    PLUGIN_DB_EXECUTE_BATCH_MAX_STATEMENTS, PLUGIN_DB_QUERY_MAX_BYTES, PLUGIN_DB_QUERY_MAX_ROWS,
    PLUGIN_DB_STATEMENT_TIMEOUT_SECS,
};

// ==================== 参数 / 批次 JSON 解析 ====================

/// 解析参数绑定 JSON 数组字符串（空串视为空数组）
pub fn parse_params_json(params_json: &str) -> Result<Vec<serde_json::Value>, String> {
    if params_json.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(params_json).map_err(|e| format!("invalid params JSON array: {}", e))
}

/// 解析 execute-batch 的 sqls-json（SQL 字符串数组）
pub fn parse_sqls_json(sqls_json: &str) -> Result<Vec<String>, String> {
    serde_json::from_str::<Vec<String>>(sqls_json)
        .map_err(|e| format!("invalid sqls JSON array: {}", e))
}
// ==================== 结果集护栏 ====================

/// 结果集护栏：行数 / 序列化字节双上限逐行检查（安全边界，不可由插件调整）
///
/// 触发记结构化 warn!（plugin_id 字段），错误消息指明上限并引导插件加 LIMIT
/// 或分批。行数上限先于字节测量判断。
pub fn push_row_capped(
    plugin_id: &str,
    rows_out: &mut Vec<serde_json::Value>,
    total_bytes: &mut usize,
    row: serde_json::Value,
) -> Result<(), String> {
    if rows_out.len() >= PLUGIN_DB_QUERY_MAX_ROWS {
        tracing::warn!(
            plugin_id = %plugin_id,
            limit = PLUGIN_DB_QUERY_MAX_ROWS,
            "plugin query result exceeded row limit"
        );
        return Err(format!(
            "database error: query result exceeds {} rows limit (add LIMIT or batch)",
            PLUGIN_DB_QUERY_MAX_ROWS
        ));
    }
    *total_bytes += serde_json::to_vec(&row)
        .map_err(|e| format!("serialize row to measure size: {}", e))?
        .len();
    if *total_bytes > PLUGIN_DB_QUERY_MAX_BYTES {
        tracing::warn!(
            plugin_id = %plugin_id,
            limit = PLUGIN_DB_QUERY_MAX_BYTES,
            "plugin query result exceeded byte limit"
        );
        return Err(format!(
            "database error: query result exceeds {} bytes limit (add LIMIT or batch)",
            PLUGIN_DB_QUERY_MAX_BYTES
        ));
    }
    rows_out.push(row);
    Ok(())
}
/// 事务控制语句白名单检测：拒绝以裸事务控制语句开头/结尾的 execute
///
/// 跨调用裸事务（BEGIN → 多次 execute → COMMIT）期间会留下未提交窗口（崩溃即
/// 丢数据、锁被长期持有）——execute-batch 是唯一受支持的事务入口（单次调用内
/// 持有事务）。
///
/// 尽力而为的检测：去除首尾空白与前导注释后取首/末 token 匹配白名单，
/// 覆盖 BEGIN/COMMIT/END/ROLLBACK/SAVEPOINT/RELEASE 常见形态，不做完整 SQL 解析。
pub fn reject_bare_transaction_control(sql: &str) -> Result<(), String> {
    let s = strip_leading_sql_comments(sql);
    let first = s.split_whitespace().next().map(normalize_sql_token);
    let last = s.split_whitespace().next_back().map(normalize_sql_token);
    let is_bare_transaction = matches!(
        first.as_deref(),
        Some("begin" | "commit" | "end" | "rollback" | "savepoint" | "release")
    ) || matches!(
        last.as_deref(),
        Some("commit" | "rollback" | "end" | "release")
    );
    if is_bare_transaction {
        return Err(
            "database error: bare transaction control statements are rejected at execute level \
             (use execute-batch for multi-statement transactions)"
                .to_string(),
        );
    }
    Ok(())
}

/// 剥掉前导空白与最多 8 层行/块注释（病态输入不无限剥）
fn strip_leading_sql_comments(sql: &str) -> &str {
    let mut s = sql.trim();
    for _ in 0..8 {
        if let Some(rest) = s.strip_prefix("--") {
            s = rest
                .split_once('\n')
                .map(|(_, after)| after)
                .unwrap_or("")
                .trim_start();
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = rest
                .split_once("*/")
                .map(|(_, after)| after)
                .unwrap_or("")
                .trim_start();
        } else {
            break;
        }
    }
    s
}

/// 归一化 SQL token：去尾分号 + 小写（用于事务控制白名单匹配）
pub fn normalize_sql_token(t: &str) -> String {
    t.trim_end_matches(';').to_lowercase()
}
/// 拒绝以文件为目标的 SQL 语句（`ATTACH` / `DETACH` / `VACUUM`）
///
/// `ATTACH DATABASE '<file>'` 在 `prepare` / `step` 期把任意 SQLite 文件挂到当前
/// 连接（返回 0 行，旧实现不报错，且挂载状态留在缓存的连接里）——绕过 `fs_auth`
/// 的文件授权模型，可读其它插件私有库与宿主主库；`VACUUM INTO '<file>'` 同样是
/// 「0 行语句 + 任意文件写」。
///
/// 纵深三层：
/// - 连接层（`wasmnest-wasm-core` 的 `Database::new`）：`SQLITE_LIMIT_ATTACHED = 0`
///   + authorizer 拒 Attach / Detach；
/// - 本函数（SQL 文本首 token）：覆盖 authorizer **不覆盖**的 `VACUUM INTO`，
///   并在语句还没到 SQLite 时就给出可读错误；
/// - 五个 WIT 原语入口全部经过本函数（`execute` / `execute_params` / `query` /
///   `query_params` / `execute_batch`）。
///
/// 检测是首 token 白名单（与 [`reject_bare_transaction_control`] 同粒度）：SQLite
/// 的 `prepare` 只执行第一条语句，`ATTACH` 只能出现在语句开头；前导注释会被剥掉。
pub fn reject_file_boundary_sql(sql: &str) -> Result<(), String> {
    let first = strip_leading_sql_comments(sql)
        .split_whitespace()
        .next()
        .map(normalize_sql_token);
    match first.as_deref() {
        Some(token @ ("attach" | "detach" | "vacuum")) => Err(format!(
            "database error: {token} is rejected (plugin databases are confined to their own file)"
        )),
        _ => Ok(()),
    }
}
/// 所有 execute / query 入口共用的 SQL 护栏（裸事务控制 + 文件边界语句）
///
/// # 单语句契约
/// 每个入口只执行**第一条**语句：`prepare` 编译后停在首条语句末尾，尾部语句
/// （`"A; B"` 的 `B`）既不执行也不报错——这是本护栏的前提（尾部若被执行，
/// ATTACH / VACUUM / 事务控制的文本检查就不再覆盖全部执行面）。批处理请走
/// [`crate::plugin_db::PluginDbHandle::execute_batch`]（逐条传入，每条独立检查；
/// 且实现侧 rusqlite 的 `extra_check` 会让带尾部的单条元素直接报
/// `MultipleStatement`）。
pub fn reject_unsafe_sql(sql: &str) -> Result<(), String> {
    reject_bare_transaction_control(sql)?;
    reject_file_boundary_sql(sql)
}

// ==================== Tests ====================

#[cfg(test)]
mod tests {
    use super::*;

    /// parse_params_json 空串视为空数组 + 非法 JSON 报错
    #[test]
    fn params_json_parse() {
        assert!(parse_params_json("").unwrap().is_empty());
        assert!(parse_params_json("[1, \"a\"]").unwrap().len() == 2);
        assert!(parse_params_json("not-json").is_err());
    }

    /// parse_sqls_json 只收字符串数组（数字 / 对象报错）
    #[test]
    fn sqls_json_parse() {
        assert_eq!(
            parse_sqls_json("[\"SELECT 1\"]").unwrap(),
            vec!["SELECT 1".to_string()]
        );
        assert!(parse_sqls_json("[]").unwrap().is_empty());
        assert!(parse_sqls_json("[1]").is_err());
        assert!(parse_sqls_json("not-json").is_err());
    }

    /// 结果集护栏：行上限纯函数（不查库）
    #[test]
    fn row_cap_enforced() {
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        for _ in 0..PLUGIN_DB_QUERY_MAX_ROWS {
            push_row_capped("p1", &mut rows, &mut bytes, serde_json::json!({"x": 1})).unwrap();
        }
        let err =
            push_row_capped("p1", &mut rows, &mut bytes, serde_json::json!({"x": 1})).unwrap_err();
        assert!(err.contains("rows limit"), "got: {err}");
    }

    /// 结果集护栏：字节上限（构造超过 32MB 的行）
    #[test]
    fn byte_cap_enforced() {
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        let big = serde_json::json!({ "pad": "x".repeat(PLUGIN_DB_QUERY_MAX_BYTES) });
        let err = push_row_capped("p1", &mut rows, &mut bytes, big).unwrap_err();
        assert!(err.contains("bytes limit"), "got: {err}");
    }

    /// 裸事务控制拒绝正反例
    #[test]
    fn bare_transaction_rejected() {
        assert!(reject_bare_transaction_control("INSERT INTO t (x) VALUES ('begin')").is_ok());
        assert!(reject_bare_transaction_control("SELECT 1").is_ok());
        assert!(reject_bare_transaction_control("-- 注释\nBEGIN").is_err());
        assert!(reject_bare_transaction_control("INSERT INTO t VALUES (1); COMMIT").is_err());
        assert!(reject_bare_transaction_control("BEGIN").is_err());
        assert!(reject_bare_transaction_control("ROLLBACK").is_err());
    }

    /// 文件边界语句（ATTACH / DETACH / VACUUM）文本拒绝正反例
    #[test]
    fn file_boundary_statements_rejected() {
        for sql in [
            "ATTACH DATABASE '/tmp/wasmnest-attach.db' AS x",
            "-- 前导注释\nATTACH ':memory:' AS x",
            "/* block */ DETACH DATABASE x",
            "VACUUM INTO '/tmp/wasmnest-vacuum.db'",
            "vacuum;",
        ] {
            assert!(
                reject_file_boundary_sql(sql).is_err(),
                "{sql} must be rejected"
            );
        }
        assert!(reject_file_boundary_sql("SELECT 'attach' AS word").is_ok());
        assert!(reject_file_boundary_sql("INSERT INTO t (x) VALUES ('vacuum')").is_ok());
        assert!(reject_unsafe_sql("BEGIN").is_err());
        assert!(reject_unsafe_sql("SELECT 1").is_ok());
    }
}
