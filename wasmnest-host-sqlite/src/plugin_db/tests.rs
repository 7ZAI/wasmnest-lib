//! `SqlitePluginDbHandle` / `SqlitePluginDbFactory` 的行为与文案测试
//!
//! 迁移自 `wasm-core::host_api::database` 与 `wasmnest-host-api-core::database`
//! 的 SQL 层用例：这些用例需要真实 SQLite，按 spec §6.2 随实现迁到本 crate；
//! 核心只保留纯护栏与假句柄用例。

use super::*;
use std::path::PathBuf;

fn mem_handle() -> SqlitePluginDbHandle {
    let db = Database::new(Path::new(":memory:")).expect("open in-memory db");
    SqlitePluginDbHandle::new("com.test.p".to_string(), Arc::new(Mutex::new(db)))
}

fn rows_of(handle: &SqlitePluginDbHandle, sql: &str) -> Result<Vec<Value>, String> {
    let mut rows = Vec::new();
    handle.query(sql, &mut |row| {
        rows.push(row);
        Ok(())
    })?;
    Ok(rows)
}

// ==================== 执行 / 查询基本形状 ====================

#[test]
fn execute_reports_affected_rows() {
    let handle = mem_handle();
    assert_eq!(handle.execute("CREATE TABLE t (a INTEGER)").unwrap(), 0);
    assert_eq!(handle.execute("INSERT INTO t VALUES (1)").unwrap(), 1);
    assert_eq!(handle.execute("INSERT INTO t VALUES (2)").unwrap(), 1);
    assert_eq!(handle.execute("DELETE FROM t").unwrap(), 2);
}

#[test]
fn query_projects_every_sqlite_storage_type() {
    let handle = mem_handle();
    handle
        .execute("CREATE TABLE typed (i INTEGER, r REAL, s TEXT, b BLOB, n NULL)")
        .unwrap();
    handle
        .execute("INSERT INTO typed VALUES (42, 1.5, 'hi', x'00ff10', NULL)")
        .unwrap();
    let rows = rows_of(&handle, "SELECT i, r, s, b, n FROM typed").unwrap();
    assert_eq!(
        rows,
        vec![serde_json::json!({
            "i": 42,
            "r": 1.5,
            "s": "hi",
            "b": "00ff10",
            "n": null,
        })]
    );
}

#[test]
fn params_bind_integers_floats_strings_and_json_fallback() {
    let handle = mem_handle();
    handle.execute("CREATE TABLE p (a, b, c, d)").unwrap();
    let affected = handle
        .execute_params(
            "INSERT INTO p VALUES (?1, ?2, ?3, ?4)",
            &[
                serde_json::json!(7),
                serde_json::json!(2.25),
                serde_json::json!("text"),
                serde_json::json!({"k": [1, 2]}),
            ],
        )
        .unwrap();
    assert_eq!(affected, 1);
    let rows = rows_of(&handle, "SELECT a, b, c, d FROM p").unwrap();
    assert_eq!(
        rows,
        vec![serde_json::json!({
            "a": 7,
            "b": 2.25,
            "c": "text",
            "d": "{\"k\":[1,2]}",
        })]
    );
}

#[test]
fn params_bind_errors_keep_prepare_bind_execute_stage_prefix() {
    // 参数个数由 rusqlite 的 extra_check 校验：缺参数必须在 bind 阶段显性报错
    let handle = mem_handle();
    handle.execute("CREATE TABLE p (a)").unwrap();
    // 多给的参数必须在 bind 阶段被拒（不会被静默忽略）
    let err = handle
        .execute_params(
            "INSERT INTO p VALUES (?1)",
            &[serde_json::json!(1), serde_json::json!(2)],
        )
        .unwrap_err();
    assert!(
        err.contains("bind"),
        "多余参数必须在 bind 阶段显性报错，got: {err}"
    );
}

// ==================== 五原语护栏（纵深防御） ====================

#[test]
fn bare_transaction_control_is_rejected_by_handle() {
    let handle = mem_handle();
    for sql in [
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT s1",
        "RELEASE s1",
        "  -- comment\nBEGIN",
    ] {
        let err = handle.execute(sql).unwrap_err();
        assert!(
            err.contains("bare transaction control"),
            "{sql} 必须被本层拒绝，got: {err}"
        );
    }
}

#[test]
fn file_boundary_sql_is_rejected_by_handle() {
    let handle = mem_handle();
    for sql in [
        "ATTACH DATABASE ':memory:' AS other",
        "DETACH DATABASE other",
        "VACUUM INTO '/tmp/x.db'",
    ] {
        let err = handle.query(sql, &mut |_| Ok(())).unwrap_err();
        assert!(
            err.contains("is rejected"),
            "{sql} 必须被本层拒绝，got: {err}"
        );
    }
}

// ==================== 单语句尾部契约 ====================

#[test]
fn execute_without_params_rejects_tail_statement() {
    let handle = mem_handle();
    let err = handle
        .execute("CREATE TABLE t (a); INSERT INTO t VALUES (1)")
        .unwrap_err();
    assert!(
        err.to_lowercase().contains("multiple") || err.to_lowercase().contains("statement"),
        "无参数 execute 对尾部必须显性报错，got: {err}"
    );
}

#[test]
fn execute_params_ignores_tail_statement() {
    let handle = mem_handle();
    // 只执行第一条；尾部既不执行也不报错（与迁移前 raw_execute 一致）
    handle
        .execute_params("CREATE TABLE t (a); INSERT INTO t VALUES (1)", &[])
        .unwrap();
    let rows = rows_of(&handle, "SELECT COUNT(*) AS c FROM t").unwrap();
    assert_eq!(rows[0]["c"], 0, "尾部语句不得执行");
}

#[test]
fn query_stops_after_first_statement() {
    let handle = mem_handle();
    let rows = rows_of(&handle, "SELECT 1 AS a; SELECT 2 AS b").unwrap();
    assert_eq!(rows, vec![serde_json::json!({"a": 1})]);
}

// ==================== 批次事务 ====================

#[test]
fn batch_runs_in_one_transaction_and_rolls_back_on_failure() {
    let handle = mem_handle();
    handle.execute("CREATE TABLE t (a)").unwrap();
    let err = handle
        .execute_batch(&[
            "INSERT INTO t VALUES (1)".to_string(),
            "INSERT INTO t VALUES (2)".to_string(),
            "INSERT INTO missing_table VALUES (3)".to_string(),
        ])
        .unwrap_err();
    assert!(
        err.contains("execute 'INSERT INTO missing_table"),
        "got: {err}"
    );
    let rows = rows_of(&handle, "SELECT COUNT(*) AS c FROM t").unwrap();
    assert_eq!(rows[0]["c"], 0, "批次失败必须整体回滚");
}

#[test]
fn batch_sums_affected_rows_and_rejects_forbidden_statements() {
    let handle = mem_handle();
    handle.execute("CREATE TABLE t (a)").unwrap();
    let total = handle
        .execute_batch(&[
            "INSERT INTO t VALUES (1)".to_string(),
            "INSERT INTO t VALUES (2)".to_string(),
        ])
        .unwrap();
    assert_eq!(total, 2);

    let err = handle.execute_batch(&["BEGIN".to_string()]).unwrap_err();
    assert!(err.contains("bare transaction control"), "got: {err}");
}

// ==================== 超时（progress handler 硬中断） ====================

#[test]
fn statement_timeout_interrupts_and_keeps_double_prefix_source() {
    let handle = mem_handle().with_timeout(Duration::from_millis(30));
    let err = handle
        .query(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) \
             SELECT x FROM cnt",
            &mut |_| Ok(()),
        )
        .unwrap_err();
    assert!(
        err.contains("statement timed out after 0s"),
        "超时文案必须自带上限（迁移前双前缀的来源），got: {err}"
    );
    assert!(
        err.starts_with("database error: "),
        "实现侧超时串自带前缀，got: {err}"
    );
}

// ==================== 工厂：布局 / 缓存 / 释放 / 路径穿越 ====================

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "wasmnest-plugin-db-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).expect("create temp root");
        Self(path)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn factory_opens_layout_and_caches_by_owner() {
    let root = TempRoot::new("layout");
    let factory = SqlitePluginDbFactory::new();
    let first = factory.open("com.test.p", &root.0).expect("open");
    first.execute("CREATE TABLE t (a)").expect("ddl");
    let second = factory.open("com.test.p", &root.0).expect("reopen");
    assert!(Arc::ptr_eq(&first, &second), "同一属主必须命中同一缓存句柄");
    assert!(
        root.0.join("com.test.p").join("plugin.db").exists(),
        "布局必须是 root/<owner>/plugin.db"
    );
}

#[test]
fn factory_rejects_traversal_owner_ids() {
    let root = TempRoot::new("traversal");
    let factory = SqlitePluginDbFactory::new();
    for owner in ["", ".", "..", "../evil", "a/b", "a\\b", "a\0b"] {
        let err = match factory.open(owner, &root.0) {
            Ok(_) => panic!("owner {owner:?} must be rejected"),
            Err(err) => err,
        };
        assert!(
            err.contains("invalid plugin id"),
            "owner {owner:?} 必须被拒绝，got: {err}"
        );
    }
}

#[test]
fn factory_drop_handle_releases_without_deleting_data() {
    let root = TempRoot::new("drop");
    let factory = SqlitePluginDbFactory::new();
    let first = factory.open("com.test.p", &root.0).expect("open");
    first.execute("CREATE TABLE t (a)").expect("ddl");
    first.execute("INSERT INTO t VALUES (1)").expect("insert");
    drop(first);
    factory.drop_handle("com.test.p");

    let reopened = factory.open("com.test.p", &root.0).expect("reopen");
    let mut rows = Vec::new();
    reopened
        .query("SELECT a FROM t", &mut |row| {
            rows.push(row);
            Ok(())
        })
        .expect("query");
    assert_eq!(rows, vec![serde_json::json!({"a": 1})]);
    assert!(
        root.0.join("com.test.p").join("plugin.db").exists(),
        "drop_handle 不得删除磁盘数据"
    );
}

#[test]
fn factory_isolates_owners_and_roots() {
    let root_a = TempRoot::new("iso-a");
    let root_b = TempRoot::new("iso-b");
    let factory_a = SqlitePluginDbFactory::new();
    let factory_b = SqlitePluginDbFactory::new();

    let a = factory_a.open("com.test.p", &root_a.0).expect("open a");
    let b = factory_b.open("com.test.p", &root_b.0).expect("open b");
    a.execute("CREATE TABLE only_in_a (x)").expect("ddl a");

    // 同一属主、不同根 = 两个独立库；b 看不到 a 的表
    assert!(
        b.query("SELECT * FROM only_in_a", &mut |_| Ok(())).is_err(),
        "不同根必须隔离"
    );
    // 同根不同属主同样隔离
    let other = factory_a
        .open("com.test.q", &root_a.0)
        .expect("open other owner");
    assert!(
        other
            .query("SELECT * FROM only_in_a", &mut |_| Ok(()))
            .is_err(),
        "不同属主必须隔离"
    );
}

#[test]
fn factory_connection_is_hardened_against_attach() {
    let root = TempRoot::new("attach");
    let factory = SqlitePluginDbFactory::new();
    let handle = factory.open("com.test.p", &root.0).expect("open");
    // 文本护栏先拒；即便绕过文本层，连接级 limit + authorizer 仍应拒绝
    let err = handle
        .execute("ATTACH DATABASE ':memory:' AS other")
        .unwrap_err();
    assert!(err.contains("is rejected"), "got: {err}");
}
