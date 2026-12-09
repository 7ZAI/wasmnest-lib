//! Guest 可见错误串 golden（T08 AC ③）
//!
//! 基线（`.scratch/2026-12-08-wasmcore-nonmechanism-abstraction/baseline.md` §3.1）
//! 记录了迁移前的真实最终字符串：同一原语内存在**单前缀 / 双前缀 / 无前缀**三种
//! 形态，都属于现状。本文件把五原语入口的整串钉住，防止迁移「顺手统一」——
//! 双前缀若确要收敛，必须另立行为修复并同批改这些用例。
//!
//! 语句超时的双前缀需要 120s 真实执行，不在本文件跑；实现侧单测
//! （`wasmnest-host-sqlite::plugin_db::tests`）钉住「实现串自带 `database error:`」
//! 这个来源，入口侧再叠一层的路径由同一 `map_err` 保证。

use crate::host_api::database::{
    plugin_db_execute, plugin_db_execute_batch, plugin_db_execute_params, plugin_db_query,
    plugin_db_query_params,
};
use crate::host_api::sqlite_scaffold::*;
use crate::permission::PERMISSION_STORAGE;
use crate::system::constants::{
    PLUGIN_DB_EXECUTE_BATCH_MAX_STATEMENTS, PLUGIN_DB_QUERY_MAX_BYTES, PLUGIN_DB_QUERY_MAX_ROWS,
};

fn granted_ports() -> (std::sync::Arc<FakePorts>, &'static str) {
    let fake = FakePorts::new();
    fake.grant("p1", &[PERMISSION_STORAGE]);
    fake.set_plugin_db("p1");
    (fake, "p1")
}

/// 权限门：五原语同一文案（无 `database error:` 前缀）
#[test]
fn permission_denied_is_unprefixed_on_all_five_entries() {
    let fake = FakePorts::new();
    let ports = as_ports(&fake);
    let calls = [
        plugin_db_execute(ports, "p1", "SELECT 1").map(|_| ()),
        plugin_db_execute_params(ports, "p1", "SELECT ?1", "[]").map(|_| ()),
        plugin_db_query(ports, "p1", "SELECT 1").map(|_| ()),
        plugin_db_query_params(ports, "p1", "SELECT ?1", "[]").map(|_| ()),
        plugin_db_execute_batch(ports, "p1", "[]").map(|_| ()),
    ];
    for outcome in calls {
        assert_eq!(outcome.unwrap_err(), "permission denied");
    }
}

/// 裸事务控制：入口直出，**单**前缀
#[test]
fn bare_transaction_error_keeps_single_prefix() {
    let (fake, plugin) = granted_ports();
    let ports = as_ports(&fake);
    let err = plugin_db_execute(ports, plugin, "BEGIN").unwrap_err();
    assert_eq!(
        err,
        "database error: bare transaction control statements are rejected at execute level \
         (use execute-batch for multi-statement transactions)"
    );
}

/// 文件边界语句：**前缀层数按入口不同**（迁移前的真实形状）
///
/// `execute` / `execute_params` 在入口先拒 ⇒ **单**前缀；`query` /
/// `query_params` / `execute_batch` 的文本拒绝发生在执行层，再被入口包一层 ⇒
/// **双**前缀。基线只记了「单前缀」，那是按 `execute` 面的简化；补整串 golden 时
/// 按五入口分别钉住，迁移不改变任何一条。
#[test]
fn file_boundary_error_prefix_depends_on_entry() {
    let (fake, plugin) = granted_ports();
    let ports = as_ports(&fake);
    for (sql, token) in [
        ("ATTACH DATABASE ':memory:' AS x", "attach"),
        ("DETACH DATABASE x", "detach"),
        ("VACUUM INTO '/tmp/x.db'", "vacuum"),
    ] {
        let single = format!(
            "database error: {token} is rejected (plugin databases are confined to their own file)"
        );
        let double = format!("database error: {single}");

        // 入口先拒：单前缀
        assert_eq!(plugin_db_execute(ports, plugin, sql).unwrap_err(), single);
        assert_eq!(
            plugin_db_execute_params(ports, plugin, sql, "[]").unwrap_err(),
            single
        );

        // 执行层文本拒绝 + 入口包装：双前缀
        assert_eq!(plugin_db_query(ports, plugin, sql).unwrap_err(), double);
        assert_eq!(
            plugin_db_query_params(ports, plugin, sql, "[]").unwrap_err(),
            double
        );
        assert_eq!(
            plugin_db_execute_batch(ports, plugin, &serde_json::to_string(&[sql]).expect("json"),)
                .unwrap_err(),
            double
        );
    }
}

/// 结果集行数上限：逐行累加在核心回调里产生，再被入口包一层 ⇒ **双**前缀
#[test]
fn row_limit_error_keeps_double_prefix() {
    let (fake, plugin) = granted_ports();
    let ports = as_ports(&fake);
    let db = fake.set_plugin_db(plugin);
    {
        let conn = db.lock().expect("db lock");
        conn.conn()
            .execute("CREATE TABLE t (x INTEGER)", [])
            .unwrap();
        let tx = conn.conn().unchecked_transaction().unwrap();
        for i in 0..(PLUGIN_DB_QUERY_MAX_ROWS + 1) {
            tx.execute(&format!("INSERT INTO t (x) VALUES ({i})"), [])
                .unwrap();
        }
        tx.commit().unwrap();
    }
    let err = plugin_db_query(ports, plugin, "SELECT x FROM t").unwrap_err();
    assert_eq!(
        err,
        format!(
            "database error: database error: query result exceeds {PLUGIN_DB_QUERY_MAX_ROWS} rows limit (add LIMIT or batch)"
        )
    );
}

/// 结果集字节上限：同 — **双**前缀
#[test]
fn byte_limit_error_keeps_double_prefix() {
    let (fake, plugin) = granted_ports();
    let ports = as_ports(&fake);
    let db = fake.set_plugin_db(plugin);
    {
        let conn = db.lock().expect("db lock");
        conn.conn().execute("CREATE TABLE t (x TEXT)", []).unwrap();
        let big = "a".repeat(PLUGIN_DB_QUERY_MAX_BYTES + 1);
        conn.conn()
            .execute(&format!("INSERT INTO t (x) VALUES ('{big}')"), [])
            .unwrap();
    }
    let err = plugin_db_query(ports, plugin, "SELECT x FROM t").unwrap_err();
    assert_eq!(
        err,
        format!(
            "database error: database error: query result exceeds {PLUGIN_DB_QUERY_MAX_BYTES} bytes limit (add LIMIT or batch)"
        )
    );
}

/// 批次语句数上限：入口直接返回，**单**前缀
#[test]
fn batch_statement_limit_error_keeps_single_prefix() {
    let (fake, plugin) = granted_ports();
    let ports = as_ports(&fake);
    let many: Vec<String> = (0..=PLUGIN_DB_EXECUTE_BATCH_MAX_STATEMENTS)
        .map(|i| format!("INSERT INTO t VALUES ({i})"))
        .collect();
    let err =
        plugin_db_execute_batch(ports, plugin, &serde_json::to_string(&many).unwrap()).unwrap_err();
    assert_eq!(
        err,
        format!(
            "database error: execute-batch exceeds {PLUGIN_DB_EXECUTE_BATCH_MAX_STATEMENTS} statements limit"
        )
    );
}

/// 参数 / sqls JSON 非法：**无**前缀（解析层错误，封装前的既有文案）
#[test]
fn invalid_json_errors_are_unprefixed() {
    let (fake, plugin) = granted_ports();
    let ports = as_ports(&fake);
    let params_err = plugin_db_execute_params(ports, plugin, "SELECT ?1", "not-json").unwrap_err();
    assert!(
        params_err.starts_with("invalid params JSON array: "),
        "got: {params_err}"
    );
    let sqls_err = plugin_db_execute_batch(ports, plugin, "not-json").unwrap_err();
    assert!(
        sqls_err.starts_with("invalid sqls JSON array: "),
        "got: {sqls_err}"
    );
}

/// SQLite 执行错误：入口包一层 ⇒ **单**前缀（且不得出现第三层）
#[test]
fn sqlite_error_keeps_single_prefix() {
    let (fake, plugin) = granted_ports();
    let ports = as_ports(&fake);
    let err = plugin_db_query(ports, plugin, "SELECT * FROM missing_table").unwrap_err();
    assert!(err.starts_with("database error: prepare: "), "got: {err}");
    assert_eq!(
        err.matches("database error:").count(),
        1,
        "SQLite 错误不得被重复前缀: {err}"
    );
}
