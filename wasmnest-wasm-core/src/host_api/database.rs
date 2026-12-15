//! `host-plugin-database` 能力域 **adapter**（实现层在共享核）
//!
//! **2026-10-09 双端机制决策（用户指令）**：主库由 wasm-core 管理，**不给任何
//! wasm-app / 插件直接调用的方法**——`host-database`（主库）接口自双端 WIT 面
//! 移除（ABI 桌面 34→35 / 移动 18→19），本文件随之为**纯插件私有库 adapter**
//! （`host-plugin-database` 5 原语）。
//!
//! ## 职责划分
//!
//! - **权限门**：本层入口先判 `storage` 位（与迁移前逐字一致，拒绝文案
//!   `permission denied`）；
//! - **纯护栏**：`wasmnest-host-api-core::database`（裸事务控制 / 文件边界语句 /
//!   参数与批次 JSON 解析 / 结果集行数+字节上限）——与 SQLite 无关，两实现共用；
//! - **SQL 执行**：`PluginDbHandle` 窄端口（实现住 `wasmnest-host-sqlite`）——
//!   连接加固、参数绑定、行投影、固定超时、事务、单语句尾部契约都在实现侧。
//!
//! 本层不再 import `rusqlite`，也不再拿得到 `rusqlite::Connection`。
//!
//! `component.rs` 绑定层零改动（`host_plugin_database::Host` impl 调用面不变）。

use std::sync::Arc;

use crate::host_api::sqlite_ports::{block_on, SqlitePorts};
use crate::permission::PERMISSION_STORAGE;
use wasmnest_host_api_core::database as core_db;
use wasmnest_host_api_core::plugin_db::PluginDbHandle;

/// 取插件私有库窄句柄（打开失败与迁移前同口径：外层统一加 `database error:`）
fn plugin_db_handle(
    ports: &dyn SqlitePorts,
    plugin_id: &str,
) -> Result<Arc<dyn PluginDbHandle>, String> {
    block_on(ports, ports.plugin_db(plugin_id.to_string()))
        .map_err(|e| format!("database error: {}", e))
}

/// 查询并按行过核心结果集护栏，产出 JSON 行数组
fn query_json(
    handle: &dyn PluginDbHandle,
    plugin_id: &str,
    sql: &str,
    params: Option<&[serde_json::Value]>,
) -> Result<serde_json::Value, String> {
    let mut rows_out: Vec<serde_json::Value> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut on_row = |row: serde_json::Value| -> Result<(), String> {
        core_db::push_row_capped(plugin_id, &mut rows_out, &mut total_bytes, row)
    };
    let result = match params {
        Some(params) => handle.query_params(sql, params, &mut on_row),
        None => handle.query(sql, &mut on_row),
    };
    result.map_err(|e| format!("database error: {}", e))?;
    Ok(serde_json::Value::Array(rows_out))
}

// ==================== 逻辑层（Component Model 绑定调用） ====================

/// 插件独立库执行 SQL（权限校验 + 超时护栏，无表名前缀校验）
pub fn plugin_db_execute(
    ports: &dyn SqlitePorts,
    plugin_id: &str,
    sql: &str,
) -> Result<u32, String> {
    if !ports.check_permission(plugin_id, PERMISSION_STORAGE, "host_plugin_db_execute") {
        return Err("permission denied".to_string());
    }
    // 裸事务控制 + 文件边界语句（ATTACH / VACUUM INTO）都在入口拒：
    // 两条都是「0 行语句」，step 期不报错，副作用会留在缓存的连接上。
    core_db::reject_unsafe_sql(sql)?;
    let handle = plugin_db_handle(ports, plugin_id)?;
    handle
        .execute(sql)
        .map_err(|e| format!("database error: {}", e))
}

/// 插件独立库查询（权限校验 + 超时护栏，无表名前缀校验）
pub fn plugin_db_query(
    ports: &dyn SqlitePorts,
    plugin_id: &str,
    sql: &str,
) -> Result<Option<String>, String> {
    if !ports.check_permission(plugin_id, PERMISSION_STORAGE, "host_plugin_db_query") {
        return Err("permission denied".to_string());
    }
    let handle = plugin_db_handle(ports, plugin_id)?;
    let value = query_json(handle.as_ref(), plugin_id, sql, None)?;
    serde_json::to_string(&value)
        .map(Some)
        .map_err(|e| format!("database error: JSON serialization failed: {}", e))
}

/// 插件独立库执行参数绑定 SQL（权限校验 + 超时护栏，无表名前缀校验）
pub fn plugin_db_execute_params(
    ports: &dyn SqlitePorts,
    plugin_id: &str,
    sql: &str,
    params_json: &str,
) -> Result<u32, String> {
    if !ports.check_permission(
        plugin_id,
        PERMISSION_STORAGE,
        "host_plugin_db_execute_params",
    ) {
        return Err("permission denied".to_string());
    }
    core_db::reject_unsafe_sql(sql)?;
    let params = core_db::parse_params_json(params_json)?;
    let handle = plugin_db_handle(ports, plugin_id)?;
    handle
        .execute_params(sql, &params)
        .map_err(|e| format!("database error: {}", e))
}

/// 插件独立库参数绑定查询（权限校验 + 超时护栏，无表名前缀校验）
pub fn plugin_db_query_params(
    ports: &dyn SqlitePorts,
    plugin_id: &str,
    sql: &str,
    params_json: &str,
) -> Result<Option<String>, String> {
    if !ports.check_permission(plugin_id, PERMISSION_STORAGE, "host_plugin_db_query_params") {
        return Err("permission denied".to_string());
    }
    let params = core_db::parse_params_json(params_json)?;
    let handle = plugin_db_handle(ports, plugin_id)?;
    let value = query_json(handle.as_ref(), plugin_id, sql, Some(&params))?;
    serde_json::to_string(&value)
        .map(Some)
        .map_err(|e| format!("database error: JSON serialization failed: {}", e))
}

/// 插件独立库事务批次执行（权限 + 语句数上限 + 超时护栏，无表名前缀校验）
pub fn plugin_db_execute_batch(
    ports: &dyn SqlitePorts,
    plugin_id: &str,
    sqls_json: &str,
) -> Result<u32, String> {
    if !ports.check_permission(
        plugin_id,
        PERMISSION_STORAGE,
        "host_plugin_db_execute_batch",
    ) {
        return Err("permission denied".to_string());
    }
    let sqls = core_db::parse_sqls_json(sqls_json)?;
    if sqls.len() > core_db::PLUGIN_DB_EXECUTE_BATCH_MAX_STATEMENTS {
        return Err(format!(
            "database error: execute-batch exceeds {} statements limit",
            core_db::PLUGIN_DB_EXECUTE_BATCH_MAX_STATEMENTS
        ));
    }
    let handle = plugin_db_handle(ports, plugin_id)?;
    handle
        .execute_batch(&sqls)
        .map_err(|e| format!("database error: {}", e))
}

#[cfg(all(test, any(feature = "desktop-assembly", feature = "test-support")))]
#[path = "../tests/host_api/database/tests.rs"]
mod tests;
