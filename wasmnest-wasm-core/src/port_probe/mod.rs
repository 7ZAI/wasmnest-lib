//! 端口与宿主装配探针
//!
//! ## 这个模块回答什么
//!
//! `wasm-core` 去具体 HTTP / SQLite / Tauri 提供者的方案，不能只停留在 spec 的示意
//! 接口上。本模块用**可编译、可运行、可复现**的最小探针回答 Phase 0 的四个问题：
//!
//! 1. 宿主 crate 能否实现并自报 `UnitExecutor`，生产组合根能否经同一条收集/注册
//!    路径找到它；漏链接与重复自报是否显性可见；两份宿主上下文的域端口是否互不串。
//! 2. 公开的 `FnOnce` 键值更新回调能否经对象安全的 `dyn` 仓储只调用一次；同锁
//!    读改写是否不丢更新；回调失败是否不落半状态；错误分类是否与现有
//!    `PluginStorage::update` 一致；真实 SQLite 与内存替身是否同一行为。
//! 3. 授权记录的行级编辑面能否在**不暴露裸 SQLite 连接**的前提下保持容量上限、
//!    来源优先、deny 记录保留、allow 操作集合并，以及现有 `revoke` / `purge` 的
//!    事务边界；真实 SQLite 与内存账本是否同一行为。
//! 4. 桌面 / 移动宿主在启动前装配必需端口的形状能否编译并显式校验缺席。
//!
//! ## 边界（为什么这不是第二份正式机制）
//!
//! - 只在 `#[cfg(test)]` 下编译，生产依赖图与源码面零变化；
//! - 端口 trait、行级会话与内存替身是**探针结论的载体**，不是生产模块；后续纵向
//!   迁移把定稿签名移入 `wasmnest-host-api-core` 时，本模块的用例是行为契约；
//! - 不改 WIT / ABI / 权限词汇 / 数据库表形状；
//! - SQLite 适配器只读现有 `schema.sql`，不另建 DDL。
//!
//! ## 探针结论
//!
//! - 键值仓储：`&mut dyn FnMut(...) -> Result<..., E>` + 一次性包装可对象安全地
//!   承载公开 `FnOnce`；实现必须在同一把锁内完成 read → callback → write。
//! - 授权账本：按 `(owner, resource, target)` 开启行级编辑会话、会话内只暴露
//!   row 操作（不暴露连接）可以表达现有 `grant` / `deny` / `revoke` / `purge`
//!   语义；`revoke` 仍是「删 allow」与「落 deny」两次独立编辑会话，不升级为
//!   跨步骤事务。
//! - 错误分类：端口错误必须能 1:1 投影 `AppError` 的 `Database` /
//!   `Serialization` / 调用方自定义类别；`parse_ops` 的坏 JSON 在现有实现里是
//!   `AppError::Internal`，探针按同一类别保留（不要顺手改成 Serialization）。
//! - 执行器自报：`inventory` 的跨 crate 自报在宿主 crate 可用；重复名必须在
//!   注册前显性报错；域端口按 `WasmHostContext` 实例取用，多上下文不串。

#![allow(dead_code)] // 探针同时服务编译断言与行为用例，部分形状只在类型层使用

use serde_json::Value;

// SQLite 适配器文件以 `_tests.rs` 结尾：`provider_boundary_lock` 只扫
// 生产源码面、跳过 `*_tests.rs`；探针本身也在 `#[cfg(test)]` 下编译。
#[path = "auth_tests.rs"]
pub(super) mod auth;
pub(super) mod executor;
#[path = "kv_tests.rs"]
pub(super) mod kv;
pub(super) mod wiring;

/// 探针错误分类（与 `AppError` 的分类一一对应；不把 `AppError` 本体塞进端口）
///
/// 端口最终住 `wasmnest-host-api-core` 时不能反向依赖 `wasm-core`，所以探针用
/// 独立错误枚举验证「分类可保留」；`Callback` 变体承载调用方自定义错误
/// （例如审批/授权回调返回的 `AppError::InvalidInput`），迁移时由唯一调用边
/// 映射回 `AppError`。
#[derive(Debug)]
pub(super) enum ProbeError {
    /// SQLite 执行失败（现有 `AppError::Database(String)`）
    Database(String),
    /// JSON 编解码失败（现有 `AppError::Serialization`）
    Serialization(String),
    /// 调用方回调原样返回的错误（类别由回调决定）
    Callback(Box<crate::AppError>),
    /// 现有实现用 `AppError::Internal` 表达的护栏/脏数据错误（如 bad ops JSON）
    Internal(String),
}

/// 错误类别（跨 `ProbeError` 与 `AppError` 比较用）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ErrorClass {
    Database,
    Serialization,
    Callback,
    Internal,
}

impl ProbeError {
    /// 探针错误类别
    pub(super) fn class(&self) -> ErrorClass {
        match self {
            Self::Database(_) => ErrorClass::Database,
            Self::Serialization(_) => ErrorClass::Serialization,
            Self::Callback(_) => ErrorClass::Callback,
            Self::Internal(_) => ErrorClass::Internal,
        }
    }
}

/// `AppError` 的分类投影（只用于与探针对账）
pub(super) fn app_error_class(err: &crate::AppError) -> ErrorClass {
    match err {
        crate::AppError::Database(_) => ErrorClass::Database,
        crate::AppError::Serialization(_) => ErrorClass::Serialization,
        crate::AppError::Internal(_) => ErrorClass::Internal,
        _ => ErrorClass::Callback,
    }
}

/// 一次性回调包装：把公开 `FnOnce` 适配成对象安全的 `FnMut` 端口
///
/// 端口方法收 `&mut dyn FnMut(...)` 才能在 `dyn` 仓储上保持对象安全；实现方
/// 必须只调用一次。本包装在第二次调用时返回显性错误而**不**再执行用户闭包，
/// 这样「实现方违规重试」不会变成业务副作用执行两次。
pub(super) struct OnceCallback<F> {
    inner: Option<F>,
}

impl<F> OnceCallback<F> {
    pub(super) fn new(f: F) -> Self {
        Self { inner: Some(f) }
    }

    /// 恰好调用一次；第二次起返回显性错误
    pub(super) fn call_once<T>(&mut self, arg: T) -> Result<Value, ProbeError>
    where
        F: FnOnce(T) -> Result<Value, ProbeError>,
    {
        let f = self.inner.take().ok_or_else(|| {
            ProbeError::Internal(
                "probe: update callback invoked more than once by the repository".to_string(),
            )
        })?;
        f(arg)
    }
}

/// 以真实 SQLite KV / 授权账本装配 `PluginStorage`（探针真实侧）
pub(super) fn sqlite_storage(
    db: wasmnest_host_sqlite::Database,
) -> std::sync::Arc<crate::storage::PluginStorage> {
    use wasmnest_host_sqlite::{SqliteAuthLedger, SqliteKvRepository};
    let db = std::sync::Arc::new(std::sync::Mutex::new(db));
    std::sync::Arc::new(crate::storage::PluginStorage::from_ports(
        std::sync::Arc::new(SqliteKvRepository::new(db.clone())),
        std::sync::Arc::new(SqliteAuthLedger::new(db)),
    ))
}

/// 探针无头上下文的持久化装配面（内存 KV/账本 + 真实 SQLite 私有库工厂）
pub(super) fn headless_parts() -> crate::host_api::context::HostStorageParts {
    crate::host_api::context::HostStorageParts {
        storage: crate::storage::PluginStorage::test_storage(),
        settings: std::sync::Arc::new(
            wasmnest_host_api_core::settings::MemorySettingsStore::default(),
        ),
        secrets: std::sync::Arc::new(
            wasmnest_host_api_core::secrets::MemorySecretsStore::default(),
        ),
        plugin_db_factory: std::sync::Arc::new(wasmnest_host_sqlite::SqlitePluginDbFactory::new()),
        plugin_db_root: Some(std::env::temp_dir()),
        events: None,
        prompts: None,
        paths: std::sync::Arc::new(crate::host_api::ports::UnimplementedHostPaths),
    }
}

/// 构造一份已 init schema 的内存主库（探针真实 SQLite 侧）
pub(super) fn memory_db() -> wasmnest_host_sqlite::Database {
    let db = wasmnest_host_sqlite::Database::new(std::path::Path::new(":memory:"))
        .expect("open in-memory probe db");
    db.init_schema().expect("init probe schema");
    db
}
