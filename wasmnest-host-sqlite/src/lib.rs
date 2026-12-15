//! 主库 / 插件私有库的唯一 SQLite 实现
//!
//! ## 这个 crate 收编什么
//!
//! - **连接**：[`Database`] 的构造与文件边界加固（`ATTACH` limit + authorizer），
//!   宿主主库（`from_connection`）与插件私有库（`new`）共用同一条加固路径；
//! - **schema**：`schema.sql` 是本仓五张表（`settings` / `plugin_storage` /
//!   `plugin_secrets` / `plugin_auth_policies` / `plugin_auth_records`）的**唯一真源**；
//! - **迁移**：[`Database::init_schema`]（含已知旧授权记录形状的让路 / 搬迁 / 索引修复、
//!   未知形状显性失败）与 [`Database::run_migrations`]（幂等，退役密钥行清理）；
//! - **设置项**：[`Setting`] 与 `get_setting` / `set_setting` / `get_all_settings`。
//!
//! ## 这个 crate 刻意不做
//!
//! 权限门、属主隔离、授权状态转移（allow/deny 优先级、容量上限、来源优先）、
//! 结果集与批次上限仍在 `wasm-core` / `wasmnest-host-api-core`——本 crate 只提供
//! **带明确原子契约**的存取与执行，不自行判断「谁可以读哪一行」。
//!
//! ## 双端只此一份
//!
//! 移动宿主曾自持 `schema.sql` 副本，已实证漂移（宿主副本建出的旧
//! `plugin_auth_records` 缺 `id`，`fs_auth` 每次读取报 `no such column: id`）。
//! 任何宿主 / 核心**不得**再持 DDL 副本；`schema_source_lock` 用例钉住
//! 「唯一真源」这条不变量（旧路径消失须显性失败，不能静默退化成空扫）。
//!
//! ## 与 `wasm-core` 的关系
//!
//! 核心已无 `db` 模块、也不再有主库类型：持久化面全部经宿主注入的窄仓储到达本 crate，
//! 核心生产源码零 `rusqlite` 直引（`provider_boundary_lock` 钉住）。本 crate 是唯一
//! 落盘实现，核心只经 `wasmnest-host-api-core` 的端口 trait 认识它。

mod auth;
mod database;
mod kv;
mod models;
mod operations;
mod plugin_db;
mod secrets;
mod settings;

// 唯一 schema 真源锁（crate 根不得有 `tests/`：平台 `capability_crates_unit_tests_only` 治理锁）
#[cfg(test)]
mod schema_source_lock;

// 依赖方向锁（AC：新增 crate 不得反向依赖核心 / 持有宿主框架与具体网络实现）
#[cfg(test)]
mod dependency_direction_lock;

pub use auth::SqliteAuthLedger;
pub use database::Database;
pub use kv::SqliteKvRepository;
pub use models::Setting;
pub use plugin_db::{SqlitePluginDbFactory, SqlitePluginDbHandle};
pub use secrets::SqliteSecretsStore;
pub use settings::SqliteSettingsStore;

// 双端错误信封真源：本 crate 的失败全部映射到既有 `AppError` 分类（`host.internal`）
pub use wasmnest_base::error::{AppError, Result};

/// `rusqlite::Error` → [`AppError::Database`] 的边界映射
///
/// 与 `wasm-core` 原 `error::db_error` 同形：`AppError::Database` 只持字符串
/// （不携带 `rusqlite::Error`），避免把 bundled SQLite 钉进地基层的默认依赖树。
pub fn db_error(err: rusqlite::Error) -> AppError {
    AppError::Database(err.to_string())
}

/// `Result<T, rusqlite::Error>` → [`Result<T>`] 的边界适配
///
/// 用法：`stmt.query_map(...).db()?` / `row.db()?` / `conn.execute(...).db()?`。
/// 孤儿规则禁止下游为 `AppError` 补写 `From<rusqlite::Error>`，故用扩展 trait
/// 在边界处显式转换，而不是把 SQLite 依赖反向塞回地基层。
pub trait DbResultExt<T> {
    /// 把 rusqlite 错误映射为 `AppError::Database`
    fn db(self) -> Result<T>;
}

impl<T> DbResultExt<T> for std::result::Result<T, rusqlite::Error> {
    fn db(self) -> Result<T> {
        self.map_err(db_error)
    }
}
