//! 执行护栏：结果行数 / 序列化字节上限 + 入口级全链路回归
//!
//! 语句超时的 progress-handler 实现属于 SQL 层，用例随实现迁到
//! `wasmnest-host-sqlite`（`plugin_db` 模块）；本文件只保留**核心入口**能看到
//! 的行为：权限门、结果集上限（经窄句柄逐行累加）、文件边界拒绝与正常读写。

use crate::host_api::database::{
    plugin_db_execute, plugin_db_execute_batch, plugin_db_execute_params, plugin_db_query,
    plugin_db_query_params,
};
use crate::host_api::sqlite_scaffold::*;
use crate::permission::PERMISSION_STORAGE;
use wasmnest_base::constants::{PLUGIN_DB_QUERY_MAX_BYTES, PLUGIN_DB_QUERY_MAX_ROWS};

/// 结果集行数超上限：逐行累加即截断报错（引导插件加 LIMIT 或分批）
#[test]
fn query_exceeding_row_limit_rejected() {
    let fake = FakePorts::new();
    let ports = as_ports(&fake);
    fake.grant("p1", &[PERMISSION_STORAGE]);
    let db = fake.set_plugin_db("p1");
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

    let err = plugin_db_query(ports, "p1", "SELECT x FROM t")
        .expect_err("result over row limit must be rejected");
    assert!(
        err.contains("rows limit") && err.contains("LIMIT"),
        "error should state row limit and guidance, got: {}",
        err
    );
}

/// 结果集序列化字节超上限（单行大字段）：截断并报错
#[test]
fn query_exceeding_byte_limit_rejected() {
    let fake = FakePorts::new();
    let ports = as_ports(&fake);
    fake.grant("p1", &[PERMISSION_STORAGE]);
    let db = fake.set_plugin_db("p1");
    {
        let conn = db.lock().expect("db lock");
        conn.conn().execute("CREATE TABLE t (x TEXT)", []).unwrap();
        let big = "a".repeat(PLUGIN_DB_QUERY_MAX_BYTES + 1);
        conn.conn()
            .execute(&format!("INSERT INTO t (x) VALUES ('{big}')"), [])
            .unwrap();
    }

    let err = plugin_db_query(ports, "p1", "SELECT x FROM t")
        .expect_err("oversized row must be rejected by byte guard");
    assert!(
        err.contains("bytes limit"),
        "error should state byte limit, got: {}",
        err
    );
}

/// 快查询且结果在双上限内：放行并保持 JSON 行数组形状
#[test]
fn query_within_limits_passes() {
    let fake = FakePorts::new();
    let ports = as_ports(&fake);
    fake.grant("p1", &[PERMISSION_STORAGE]);
    fake.set_plugin_db("p1");
    plugin_db_execute(ports, "p1", "CREATE TABLE t (x INTEGER)").expect("create table");
    for i in 0..100i64 {
        plugin_db_execute_params(
            ports,
            "p1",
            "INSERT INTO t (x) VALUES (?1)",
            &format!("[{i}]"),
        )
        .expect("insert");
    }
    let out = plugin_db_query(ports, "p1", "SELECT x FROM t ORDER BY x")
        .expect("query")
        .expect("query result json");
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 100);
}

/// 文件边界语句：ATTACH / VACUUM INTO 在五个 WIT 原语入口全部被拒（2026-11-09 审核 2.1）
///
/// 两类语句都是「0 行 + step 期副作用」：旧实现的 `query` / `query_params` / `batch`
/// 能静默挂载任意 SQLite 文件（绕过 `fs_auth` 的文件授权模型）或写任意路径。
/// 用真实入口链路（FakePorts 的私有库也是 `Database::new`，连接层闸同样在位）。
#[test]
fn plugin_db_rejects_file_boundary_sql() {
    let fake = FakePorts::new();
    let ports = as_ports(&fake);
    fake.grant("p1", &[PERMISSION_STORAGE]);
    fake.set_plugin_db("p1");
    plugin_db_execute(ports, "p1", "CREATE TABLE t (x INTEGER)").expect("create table");

    for sql in [
        "ATTACH DATABASE '/tmp/wasmnest-escape.db' AS x",
        "VACUUM INTO '/tmp/wasmnest-escape.db'",
        "-- 前导注释\nATTACH ':memory:' AS x",
    ] {
        let outcomes = [
            plugin_db_execute(ports, "p1", sql).map(|_| ()),
            plugin_db_execute_params(ports, "p1", sql, "[]").map(|_| ()),
            plugin_db_query(ports, "p1", sql).map(|_| ()),
            plugin_db_query_params(ports, "p1", sql, "[]").map(|_| ()),
            plugin_db_execute_batch(ports, "p1", &serde_json::to_string(&[sql]).unwrap())
                .map(|_| ()),
        ];
        for outcome in outcomes {
            let err = outcome.expect_err(&format!("'{sql}' must be rejected at every entry"));
            assert!(
                err.contains("confined to their own file"),
                "unexpected error for '{sql}': {err}"
            );
        }
    }

    // 正常 DML / 查询 / 批次不受影响
    plugin_db_execute(ports, "p1", "INSERT INTO t (x) VALUES (1)")
        .expect("normal insert still works");
    let out = plugin_db_query(ports, "p1", "SELECT x FROM t")
        .expect("query")
        .expect("query result json");
    assert_eq!(out, "[{\"x\":1}]");
}

/// 入口级回归：插件私有库 execute/query/参数绑定经护栏全链路（权限 + 上限；
/// 私有库无前缀约束——整库属主）
#[test]
fn plugin_db_entry_execute_and_query_with_guards() {
    let fake = FakePorts::new();
    let ports = as_ports(&fake);
    fake.grant("p1", &[PERMISSION_STORAGE]);
    fake.set_plugin_db("p1");
    plugin_db_execute(ports, "p1", "CREATE TABLE t (x INTEGER)").expect("create table");
    for i in 0..3i64 {
        let params = format!("[{}]", i);
        plugin_db_execute_params(ports, "p1", "INSERT INTO t (x) VALUES (?1)", &params)
            .expect("insert with params");
    }
    let out = plugin_db_query(ports, "p1", "SELECT x FROM t ORDER BY x")
        .expect("query")
        .expect("query result json");
    assert_eq!(out, "[{\"x\":0},{\"x\":1},{\"x\":2}]");
    let out_params = plugin_db_query_params(
        ports,
        "p1",
        "SELECT x FROM t WHERE x >= ?1 ORDER BY x",
        "[1]",
    )
    .expect("query params")
    .expect("query params json");
    assert_eq!(out_params, "[{\"x\":1},{\"x\":2}]");
}
