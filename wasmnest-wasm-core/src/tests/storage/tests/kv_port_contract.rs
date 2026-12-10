//! KV 窄仓储端口契约（真实 SQLite 实现 × 内存替身 × 核心侧错误映射）
//!
//! 端口定义在 `wasmnest-host-api-core::kv`：实现侧只负责「怎么存」，核心侧
//! `PluginStorage` 负责 `Value ⇄ String` 与错误分类。本文件钉三件事：
//!
//! - 两份实现满足同一条端口契约（往返 / 属主隔离 / 回调恰好一次 / 失败不写 /
//!   insert-if-absent / 清空范围）；
//! - 同锁读改写在并发下不丢更新；
//! - 核心侧的分类映射：端口只搬字符串，坏 JSON 归 `Serialization`、SQL 失败归
//!   `Database`、调用方回调错误原样带回；实现方违规重试不得让用户闭包跑两次。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use wasmnest_host_api_core::kv::PluginKvRepository;
use wasmnest_host_sqlite::{Database, SqliteAuthLedger, SqliteKvRepository};

use crate::storage::{MemoryAuthLedger, MemoryKvRepository, PluginStorage};

/// 已跑过生产初始化的内存主库（表结构与生产一致）
fn sqlite_db() -> Arc<Mutex<Database>> {
    let db = Database::new(std::path::Path::new(":memory:")).expect("open in-memory db");
    db.init_schema().expect("init schema");
    Arc::new(Mutex::new(db))
}

fn sqlite_repo(db: &Arc<Mutex<Database>>) -> SqliteKvRepository {
    SqliteKvRepository::new(db.clone())
}

/// 真实 SQLite 上的 `PluginStorage`（KV 与账本绑同一把锁）
fn storage_over(db: &Arc<Mutex<Database>>) -> PluginStorage {
    PluginStorage::from_ports(
        Arc::new(SqliteKvRepository::new(db.clone())),
        Arc::new(SqliteAuthLedger::new(db.clone())),
    )
}

/// 端口契约（两份实现共用同一份判据；端口只搬 JSON 字符串，不解释内容）
fn assert_kv_contract(repo: &dyn PluginKvRepository) {
    // 缺行 = None
    assert_eq!(repo.get_json("owner-a", "k").expect("get missing"), None);

    // 往返
    repo.set_json("owner-a", "k", r#"{"n":1}"#).expect("set");
    assert_eq!(
        repo.get_json("owner-a", "k").expect("get"),
        Some(r#"{"n":1}"#.to_string())
    );

    // 原子更新：回调恰好一次、可见前值
    let calls = AtomicUsize::new(0);
    repo.update_json_once("owner-a", "k", &mut |previous| {
        calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(previous.as_deref(), Some(r#"{"n":1}"#), "回调必须看到前值");
        Ok(r#"{"n":2}"#.to_string())
    })
    .expect("update_json_once");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "回调恰好一次");
    assert_eq!(
        repo.get_json("owner-a", "k").expect("get after update"),
        Some(r#"{"n":2}"#.to_string())
    );

    // 回调失败：上抛、不重试、不落半状态
    let calls = AtomicUsize::new(0);
    let err = repo
        .update_json_once("owner-a", "k", &mut |_previous| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err("callback refused".to_string())
        })
        .expect_err("回调失败必须上抛");
    assert_eq!(err, "callback refused", "回调错误文本原样带回");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "失败回调不得重试");
    assert_eq!(
        repo.get_json("owner-a", "k").expect("get after failure"),
        Some(r#"{"n":2}"#.to_string()),
        "回调失败不得落半状态"
    );

    // insert-if-absent：已有值优先（文件迁移不得覆盖更新的库值），新 key 才写入
    repo.insert_json_if_absent("owner-a", "k", r#"{"n":99}"#)
        .expect("insert existing");
    assert_eq!(
        repo.get_json("owner-a", "k").expect("get"),
        Some(r#"{"n":2}"#.to_string())
    );
    repo.insert_json_if_absent("owner-a", "migrated", r#"{"n":7}"#)
        .expect("insert new");
    assert_eq!(
        repo.get_json("owner-a", "migrated").expect("get"),
        Some(r#"{"n":7}"#.to_string())
    );

    // 属主隔离：delete / has_any / clear_all 只作用于本属主
    repo.delete("owner-a", "migrated").expect("delete");
    assert_eq!(repo.get_json("owner-a", "migrated").expect("get"), None);
    repo.delete("owner-a", "migrated").expect("delete again");
    repo.set_json("owner-b", "keep", "true")
        .expect("set owner-b");
    assert!(repo.has_any("owner-a").expect("has_any"));
    assert!(!repo.has_any("owner-c").expect("has_any empty owner"));
    repo.clear_all("owner-a").expect("clear_all");
    assert!(!repo.has_any("owner-a").expect("has_any after clear"));
    assert_eq!(
        repo.get_json("owner-b", "keep").expect("get other owner"),
        Some("true".to_string()),
        "清空不得跨属主"
    );
}

#[test]
fn memory_repo_matches_the_kv_contract() {
    assert_kv_contract(&MemoryKvRepository::default());
}

#[test]
fn sqlite_repo_matches_the_kv_contract() {
    let db = sqlite_db();
    assert_kv_contract(&sqlite_repo(&db));
}

/// 8 线程 × 25 次读改写：同锁语义下终值必须是 200（丢更新即少于 200）
fn assert_no_lost_updates(repo: Arc<dyn PluginKvRepository>) {
    repo.set_json("owner", "counter", "0").expect("seed");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let repo = Arc::clone(&repo);
        handles.push(std::thread::spawn(move || {
            for _ in 0..25 {
                repo.update_json_once("owner", "counter", &mut |previous| {
                    let n: i64 = previous
                        .as_deref()
                        .and_then(|raw| serde_json::from_str(raw).ok())
                        .unwrap_or_default();
                    Ok((n + 1).to_string())
                })
                .expect("concurrent update");
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker thread");
    }
    assert_eq!(
        repo.get_json("owner", "counter").expect("get"),
        Some("200".to_string()),
        "同锁读改写不得丢更新"
    );
}

#[test]
fn concurrent_updates_do_not_lose_updates_memory() {
    assert_no_lost_updates(Arc::new(MemoryKvRepository::default()));
}

#[test]
fn concurrent_updates_do_not_lose_updates_sqlite() {
    let db = sqlite_db();
    assert_no_lost_updates(Arc::new(sqlite_repo(&db)));
}

/// 违规实现：把回调调用两次（端口契约明令恰好一次）
struct DoubleCallingRepo {
    inner: MemoryKvRepository,
}

impl PluginKvRepository for DoubleCallingRepo {
    fn get_json(&self, owner: &str, key: &str) -> Result<Option<String>, String> {
        self.inner.get_json(owner, key)
    }
    fn set_json(&self, owner: &str, key: &str, json: &str) -> Result<(), String> {
        self.inner.set_json(owner, key, json)
    }
    fn delete(&self, owner: &str, key: &str) -> Result<(), String> {
        self.inner.delete(owner, key)
    }
    fn update_json_once(
        &self,
        owner: &str,
        key: &str,
        f: &mut dyn FnMut(Option<String>) -> Result<String, String>,
    ) -> Result<(), String> {
        let _ = f(self.inner.get_json(owner, key)?)?;
        // 第二次调用：核心侧的一次性适配必须挡住，不得再执行用户闭包
        let _ = f(None)?;
        Ok(())
    }
    fn has_any(&self, owner: &str) -> Result<bool, String> {
        self.inner.has_any(owner)
    }
    fn clear_all(&self, owner: &str) -> Result<(), String> {
        self.inner.clear_all(owner)
    }
    fn insert_json_if_absent(&self, owner: &str, key: &str, json: &str) -> Result<(), String> {
        self.inner.insert_json_if_absent(owner, key, json)
    }
}

#[tokio::test]
async fn double_calling_repo_cannot_run_user_callback_twice() {
    let storage = PluginStorage::from_ports(
        Arc::new(DoubleCallingRepo {
            inner: MemoryKvRepository::default(),
        }),
        Arc::new(MemoryAuthLedger::default()),
    );
    let calls = AtomicUsize::new(0);
    let err = storage
        .update("owner", "key", |_previous| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!(1))
        })
        .await
        .expect_err("实现方违规重试必须显性报错");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "用户闭包不得执行两次");
    assert!(
        matches!(err, crate::AppError::Internal(_)),
        "重复调用归内部违约: {err:?}"
    );
    assert!(
        err.to_string().contains("more than once"),
        "错误文本须点名回调被重复调用: {err}"
    );
}

#[tokio::test]
async fn malformed_json_is_serialization_class_and_port_returns_raw() {
    let db = sqlite_db();
    db.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .conn()
        .execute(
            "INSERT INTO plugin_storage (plugin_id, key, value, updated_at) \
             VALUES ('owner', 'key', 'not-json', 'now')",
            [],
        )
        .expect("seed malformed json");

    // 端口只搬字符串：坏 JSON 不是端口错误
    assert_eq!(
        sqlite_repo(&db)
            .get_json("owner", "key")
            .expect("port read"),
        Some("not-json".to_string()),
        "端口不得解释行内容"
    );

    // 核心侧解析失败归 Serialization（读面与更新面同一分类）
    let storage = storage_over(&db);
    let err = storage
        .get("owner", "key")
        .await
        .expect_err("坏 JSON 必须报错");
    assert!(
        matches!(err, crate::AppError::Serialization(_)),
        "读面坏 JSON 归 Serialization: {err:?}"
    );
    let err = storage
        .update("owner", "key", |_previous| Ok(serde_json::json!(1)))
        .await
        .expect_err("坏前值必须报错");
    assert!(
        matches!(err, crate::AppError::Serialization(_)),
        "更新面坏前值归 Serialization: {err:?}"
    );
}

#[tokio::test]
async fn sql_failure_is_database_class() {
    let db = sqlite_db();
    db.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .conn()
        .execute("DROP TABLE plugin_storage", [])
        .expect("drop table");

    let port_err = sqlite_repo(&db)
        .get_json("owner", "key")
        .expect_err("缺表必须上抛");
    assert!(!port_err.is_empty(), "端口错误须带实现侧文本");

    let err = storage_over(&db)
        .get("owner", "key")
        .await
        .expect_err("缺表必须报错");
    assert!(
        matches!(err, crate::AppError::Database(_)),
        "SQL 失败归 Database: {err:?}"
    );
}

#[tokio::test]
async fn caller_error_class_is_preserved() {
    let db = sqlite_db();
    let storage = storage_over(&db);
    let err = storage
        .update("owner", "key", |_previous| {
            Err(crate::AppError::InvalidInput(
                "refused by callback".to_string(),
            ))
        })
        .await
        .expect_err("回调错误必须上抛");
    assert!(
        matches!(err, crate::AppError::InvalidInput(_)),
        "回调的 AppError 类别不得被端口吞掉或改写: {err:?}"
    );
    assert!(
        err.to_string().contains("refused by callback"),
        "回调错误文本原样带回: {err}"
    );
}
