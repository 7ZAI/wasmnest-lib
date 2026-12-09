//! 插件 KV 仓储端口探针（`FnOnce` 更新回调 + 真实 SQLite / 内存替身）
//!
//! 目标不是再造一个存储实现，而是回答：
//!
//! - 公开 `PluginStorage::update<F: FnOnce>` 的调用语义能否经**对象安全**的
//!   `dyn` 仓储承载（`&mut dyn FnMut` + 一次性包装），且回调只执行一次；
//! - 同锁 read → callback → write 是否不丢并发更新；
//! - 回调失败是否**不写**（不落半状态）；
//! - 端口错误分类能否与现有 `PluginStorage::update` 对齐（`Database` /
//!   `Serialization` / 调用方自定义）。
//!
//! 真实 SQLite 侧使用现有 `schema.sql` 的 `plugin_storage` 表；内存侧只做同一
//! 契约的最小替身。两者跑同一组用例，避免「只测 mock」。

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::port_probe::{app_error_class, memory_db, ErrorClass, OnceCallback, ProbeError};
use crate::AppError;

/// 对象安全端口（生产候选住 `wasmnest-host-api-core`）
///
/// 方法返回探针错误分类；迁移时由唯一调用边投影回 `AppError`。实现必须在
/// **同一把锁 / 同一原子域**内完成 `update_once` 的读、回调、写，禁止无锁
/// get + set 或回调重试。
pub(super) trait PluginKvRepository: Send + Sync {
    fn get(&self, owner: &str, key: &str) -> Result<Option<Value>, ProbeError>;
    fn set(&self, owner: &str, key: &str, value: Value) -> Result<(), ProbeError>;
    fn delete(&self, owner: &str, key: &str) -> Result<(), ProbeError>;

    /// 原子读-改-写：实现必须**恰好调用一次** `f`，并在 `f` 返回 `Err` 时不写
    fn update_once(
        &self,
        owner: &str,
        key: &str,
        f: &mut dyn FnMut(Option<Value>) -> Result<Value, ProbeError>,
    ) -> Result<(), ProbeError>;

    fn has_any(&self, owner: &str) -> Result<bool, ProbeError>;
    fn clear_all(&self, owner: &str) -> Result<(), ProbeError>;

    /// 旧文件逐 key 迁移：已存在则保留现有值（insert-if-absent）
    fn insert_if_absent(&self, owner: &str, key: &str, value: Value) -> Result<(), ProbeError>;
}

/// 公开 `FnOnce` 调用面：把一次性闭包适配成 `&mut dyn FnMut` 后交给端口
fn update_once<F>(
    repo: &dyn PluginKvRepository,
    owner: &str,
    key: &str,
    f: F,
) -> Result<(), ProbeError>
where
    F: FnOnce(Option<Value>) -> Result<Value, ProbeError>,
{
    let mut once = OnceCallback::new(f);
    let mut adapter = |previous: Option<Value>| once.call_once(previous);
    repo.update_once(owner, key, &mut adapter)
}

// ==================== 内存替身 ====================

#[derive(Default)]
pub(super) struct MemoryKvRepo {
    rows: Mutex<HashMap<(String, String), Value>>,
}

impl MemoryKvRepo {
    pub(super) fn new() -> Self {
        Self::default()
    }

    fn lock_rows(&self) -> std::sync::MutexGuard<'_, HashMap<(String, String), Value>> {
        self.rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn owner_key(owner: &str, key: &str) -> (String, String) {
        (owner.to_string(), key.to_string())
    }
}

impl PluginKvRepository for MemoryKvRepo {
    fn get(&self, owner: &str, key: &str) -> Result<Option<Value>, ProbeError> {
        Ok(self.lock_rows().get(&Self::owner_key(owner, key)).cloned())
    }

    fn set(&self, owner: &str, key: &str, value: Value) -> Result<(), ProbeError> {
        self.lock_rows().insert(Self::owner_key(owner, key), value);
        Ok(())
    }

    fn delete(&self, owner: &str, key: &str) -> Result<(), ProbeError> {
        self.lock_rows().remove(&Self::owner_key(owner, key));
        Ok(())
    }

    fn update_once(
        &self,
        owner: &str,
        key: &str,
        f: &mut dyn FnMut(Option<Value>) -> Result<Value, ProbeError>,
    ) -> Result<(), ProbeError> {
        // 锁覆盖读取、回调与写入：回调返回 Err 时直接返回，未写任何值
        let mut rows = self.lock_rows();
        let previous = rows.get(&Self::owner_key(owner, key)).cloned();
        let next = f(previous)?;
        rows.insert(Self::owner_key(owner, key), next);
        Ok(())
    }

    fn has_any(&self, owner: &str) -> Result<bool, ProbeError> {
        Ok(self
            .lock_rows()
            .keys()
            .any(|(row_owner, _)| row_owner == owner))
    }

    fn clear_all(&self, owner: &str) -> Result<(), ProbeError> {
        self.lock_rows()
            .retain(|(row_owner, _), _| row_owner != owner);
        Ok(())
    }

    fn insert_if_absent(&self, owner: &str, key: &str, value: Value) -> Result<(), ProbeError> {
        self.lock_rows()
            .entry(Self::owner_key(owner, key))
            .or_insert(value);
        Ok(())
    }
}

// ==================== 真实 SQLite 替身 ====================

struct SqliteKvRepo {
    db: Arc<Mutex<wasmnest_host_sqlite::Database>>,
}

impl SqliteKvRepo {
    fn new(db: wasmnest_host_sqlite::Database) -> Self {
        Self {
            db: Arc::new(Mutex::new(db)),
        }
    }

    fn lock_db(&self) -> std::sync::MutexGuard<'_, wasmnest_host_sqlite::Database> {
        self.db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl PluginKvRepository for SqliteKvRepo {
    fn get(&self, owner: &str, key: &str) -> Result<Option<Value>, ProbeError> {
        let db = self.lock_db();
        let raw = db.conn().query_row(
            "SELECT value FROM plugin_storage WHERE plugin_id = ?1 AND key = ?2",
            rusqlite::params![owner, key],
            |row| row.get::<_, String>(0),
        );
        match raw {
            Ok(raw) => serde_json::from_str(&raw)
                .map(Some)
                .map_err(|e| ProbeError::Serialization(e.to_string())),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(ProbeError::Database(e.to_string())),
        }
    }

    fn set(&self, owner: &str, key: &str, value: Value) -> Result<(), ProbeError> {
        let raw =
            serde_json::to_string(&value).map_err(|e| ProbeError::Serialization(e.to_string()))?;
        let db = self.lock_db();
        db.conn()
            .execute(
                "INSERT INTO plugin_storage (plugin_id, key, value, updated_at) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(plugin_id, key) DO UPDATE SET value = ?3, updated_at = ?4",
                rusqlite::params![owner, key, raw, chrono::Utc::now().to_rfc3339()],
            )
            .map_err(|e| ProbeError::Database(e.to_string()))?;
        Ok(())
    }

    fn delete(&self, owner: &str, key: &str) -> Result<(), ProbeError> {
        let db = self.lock_db();
        db.conn()
            .execute(
                "DELETE FROM plugin_storage WHERE plugin_id = ?1 AND key = ?2",
                rusqlite::params![owner, key],
            )
            .map_err(|e| ProbeError::Database(e.to_string()))?;
        Ok(())
    }

    fn update_once(
        &self,
        owner: &str,
        key: &str,
        f: &mut dyn FnMut(Option<Value>) -> Result<Value, ProbeError>,
    ) -> Result<(), ProbeError> {
        // 与现有 PluginStorage::update 同形：一把 DB 锁覆盖读、回调、写
        let db = self.lock_db();
        let conn = db.conn();
        let previous = {
            let mut stmt = conn
                .prepare("SELECT value FROM plugin_storage WHERE plugin_id = ?1 AND key = ?2")
                .map_err(|e| ProbeError::Database(e.to_string()))?;
            match stmt.query_row(rusqlite::params![owner, key], |row| row.get::<_, String>(0)) {
                Ok(raw) => Some(
                    serde_json::from_str::<Value>(&raw)
                        .map_err(|e| ProbeError::Serialization(e.to_string()))?,
                ),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(ProbeError::Database(e.to_string())),
            }
        };
        let next = f(previous)?;
        let raw =
            serde_json::to_string(&next).map_err(|e| ProbeError::Serialization(e.to_string()))?;
        conn.execute(
            "INSERT INTO plugin_storage (plugin_id, key, value, updated_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(plugin_id, key) DO UPDATE SET value = ?3, updated_at = ?4",
            rusqlite::params![owner, key, raw, chrono::Utc::now().to_rfc3339()],
        )
        .map_err(|e| ProbeError::Database(e.to_string()))?;
        Ok(())
    }

    fn has_any(&self, owner: &str) -> Result<bool, ProbeError> {
        let db = self.lock_db();
        let exists: i64 = db
            .conn()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM plugin_storage WHERE plugin_id = ?1)",
                rusqlite::params![owner],
                |row| row.get(0),
            )
            .map_err(|e| ProbeError::Database(e.to_string()))?;
        Ok(exists != 0)
    }

    fn clear_all(&self, owner: &str) -> Result<(), ProbeError> {
        let db = self.lock_db();
        db.conn()
            .execute(
                "DELETE FROM plugin_storage WHERE plugin_id = ?1",
                rusqlite::params![owner],
            )
            .map_err(|e| ProbeError::Database(e.to_string()))?;
        Ok(())
    }

    fn insert_if_absent(&self, owner: &str, key: &str, value: Value) -> Result<(), ProbeError> {
        let raw =
            serde_json::to_string(&value).map_err(|e| ProbeError::Serialization(e.to_string()))?;
        let db = self.lock_db();
        db.conn()
            .execute(
                "INSERT INTO plugin_storage (plugin_id, key, value, updated_at) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(plugin_id, key) DO NOTHING",
                rusqlite::params![owner, key, raw, chrono::Utc::now().to_rfc3339()],
            )
            .map_err(|e| ProbeError::Database(e.to_string()))?;
        Ok(())
    }
}

// ==================== 契约用例（两个实现同跑） ====================

fn assert_kv_contract(repo: &dyn PluginKvRepository) {
    // 基本读写 + 属主隔离
    assert_eq!(repo.get("owner-a", "k").expect("get"), None);
    repo.set("owner-a", "k", json!({"n": 1})).expect("set");
    assert_eq!(
        repo.get("owner-a", "k").expect("get"),
        Some(json!({"n": 1}))
    );
    assert_eq!(repo.get("owner-b", "k").expect("get"), None);
    assert!(repo.has_any("owner-a").expect("has_any"));
    assert!(!repo.has_any("owner-b").expect("has_any"));

    // update_once：恰好一次 + 持久化
    let calls = AtomicUsize::new(0);
    update_once(repo, "owner-a", "k", |previous| {
        calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(previous, Some(json!({"n": 1})));
        Ok(json!({"n": 2}))
    })
    .expect("update_once");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        repo.get("owner-a", "k").expect("get"),
        Some(json!({"n": 2}))
    );

    // 回调失败不落半状态
    let err = update_once(repo, "owner-a", "k", |_previous| {
        Err(ProbeError::Callback(Box::new(AppError::InvalidInput(
            "probe callback refused".to_string(),
        ))))
    })
    .expect_err("callback error must propagate");
    assert_eq!(err.class(), ErrorClass::Callback);
    assert_eq!(
        repo.get("owner-a", "k").expect("get"),
        Some(json!({"n": 2})),
        "回调失败后值不得改变"
    );

    // insert_if_absent：已有值优先，新 key 才写入
    repo.insert_if_absent("owner-a", "k", json!({"n": 99}))
        .expect("insert_if_absent existing");
    assert_eq!(
        repo.get("owner-a", "k").expect("get"),
        Some(json!({"n": 2}))
    );
    repo.insert_if_absent("owner-a", "migrated", json!({"n": 7}))
        .expect("insert_if_absent new");
    assert_eq!(
        repo.get("owner-a", "migrated").expect("get"),
        Some(json!({"n": 7}))
    );

    // delete / clear_all 属主隔离
    repo.delete("owner-a", "migrated").expect("delete");
    assert_eq!(repo.get("owner-a", "migrated").expect("get"), None);
    repo.set("owner-b", "keep", json!(true))
        .expect("set owner-b");
    repo.clear_all("owner-a").expect("clear_all");
    assert!(!repo.has_any("owner-a").expect("has_any"));
    assert_eq!(repo.get("owner-b", "keep").expect("get"), Some(json!(true)));
}

#[test]
fn memory_repo_matches_the_kv_contract() {
    assert_kv_contract(&MemoryKvRepo::new());
}

#[test]
fn sqlite_repo_matches_the_kv_contract() {
    assert_kv_contract(&SqliteKvRepo::new(memory_db()));
}

// ==================== 一次性包装的防重试证据 ====================

/// 违规实现：故意把回调调用两次
struct DoubleCallingRepo {
    lock: Mutex<()>,
}

impl PluginKvRepository for DoubleCallingRepo {
    fn get(&self, _owner: &str, _key: &str) -> Result<Option<Value>, ProbeError> {
        Ok(None)
    }
    fn set(&self, _owner: &str, _key: &str, _value: Value) -> Result<(), ProbeError> {
        Ok(())
    }
    fn delete(&self, _owner: &str, _key: &str) -> Result<(), ProbeError> {
        Ok(())
    }
    fn update_once(
        &self,
        _owner: &str,
        _key: &str,
        f: &mut dyn FnMut(Option<Value>) -> Result<Value, ProbeError>,
    ) -> Result<(), ProbeError> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = f(None)?;
        // 第二次调用必须被一次性包装挡住，而不是再执行用户闭包
        let _ = f(None)?;
        Ok(())
    }
    fn has_any(&self, _owner: &str) -> Result<bool, ProbeError> {
        Ok(false)
    }
    fn clear_all(&self, _owner: &str) -> Result<(), ProbeError> {
        Ok(())
    }
    fn insert_if_absent(&self, _owner: &str, _key: &str, _value: Value) -> Result<(), ProbeError> {
        Ok(())
    }
}

#[test]
fn once_wrapper_blocks_second_invocation_without_reexecuting_callback() {
    let repo = DoubleCallingRepo {
        lock: Mutex::new(()),
    };
    let calls = AtomicUsize::new(0);
    let err = update_once(&repo, "owner", "key", |_previous| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(json!(1))
    })
    .expect_err("第二次调用必须返回显性错误");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "用户闭包不得执行两次");
    assert!(
        format!("{err:?}").contains("more than once"),
        "错误文本须点名回调被重复调用: {err:?}"
    );
}

#[test]
fn concurrent_updates_do_not_lose_updates_memory() {
    let repo = Arc::new(MemoryKvRepo::new());
    repo.set("owner", "counter", json!(0)).expect("seed");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let repo = Arc::clone(&repo);
        handles.push(std::thread::spawn(move || {
            for _ in 0..25 {
                update_once(repo.as_ref(), "owner", "counter", |previous| {
                    let n = previous
                        .as_ref()
                        .and_then(Value::as_i64)
                        .unwrap_or_default();
                    Ok(json!(n + 1))
                })
                .expect("concurrent update");
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker thread");
    }
    assert_eq!(
        repo.get("owner", "counter").expect("get"),
        Some(json!(200)),
        "同锁读改写不得丢更新"
    );
}

#[test]
fn concurrent_updates_do_not_lose_updates_sqlite() {
    let repo = Arc::new(SqliteKvRepo::new(memory_db()));
    repo.set("owner", "counter", json!(0)).expect("seed");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let repo = Arc::clone(&repo);
        handles.push(std::thread::spawn(move || {
            for _ in 0..25 {
                update_once(repo.as_ref(), "owner", "counter", |previous| {
                    let n = previous
                        .as_ref()
                        .and_then(Value::as_i64)
                        .unwrap_or_default();
                    Ok(json!(n + 1))
                })
                .expect("concurrent update");
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker thread");
    }
    assert_eq!(
        repo.get("owner", "counter").expect("get"),
        Some(json!(200)),
        "同锁读改写不得丢更新"
    );
}

// ==================== 与现有 PluginStorage 的错误分类对账 ====================

fn block_on_storage_update(storage: &crate::storage::PluginStorage) -> Result<(), AppError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("probe runtime");
    runtime.block_on(storage.update("owner", "key", |_previous| Ok(Value::Null)))
}

#[test]
fn serialization_error_class_matches_plugin_storage() {
    let real_db = memory_db();
    real_db
        .conn()
        .execute(
            "INSERT INTO plugin_storage (plugin_id, key, value, updated_at) \
             VALUES ('owner', 'key', 'not-json', 'now')",
            [],
        )
        .expect("seed malformed json");
    let storage = super::sqlite_storage(real_db);
    let real_err = block_on_storage_update(&storage).expect_err("bad json must error");
    assert!(
        matches!(real_err, AppError::Serialization(_)),
        "现有实现把坏 JSON 归为 Serialization: {real_err:?}"
    );

    let repo = SqliteKvRepo::new(memory_db());
    repo.lock_db()
        .conn()
        .execute(
            "INSERT INTO plugin_storage (plugin_id, key, value, updated_at) \
             VALUES ('owner', 'key', 'not-json', 'now')",
            [],
        )
        .expect("seed malformed json");
    let probe_err = update_once(&repo, "owner", "key", |_previous| Ok(Value::Null))
        .expect_err("bad json must error");
    assert_eq!(probe_err.class(), ErrorClass::Serialization);
    assert_eq!(
        probe_err.class(),
        app_error_class(&real_err),
        "端口错误分类必须与现有调用者一致"
    );
}

#[test]
fn database_error_class_matches_plugin_storage() {
    let real_db = memory_db();
    real_db
        .conn()
        .execute("DROP TABLE plugin_storage", [])
        .expect("drop table");
    let storage = super::sqlite_storage(real_db);
    let real_err = block_on_storage_update(&storage).expect_err("missing table must error");
    assert!(
        matches!(real_err, AppError::Database(_)),
        "现有实现把 SQL 失败归为 Database: {real_err:?}"
    );

    let repo = SqliteKvRepo::new(memory_db());
    repo.lock_db()
        .conn()
        .execute("DROP TABLE plugin_storage", [])
        .expect("drop table");
    let probe_err = update_once(&repo, "owner", "key", |_previous| Ok(Value::Null))
        .expect_err("missing table must error");
    assert_eq!(probe_err.class(), ErrorClass::Database);
    assert_eq!(probe_err.class(), app_error_class(&real_err));
}

#[test]
fn callback_error_class_is_preserved() {
    let repo = SqliteKvRepo::new(memory_db());
    let err = update_once(&repo, "owner", "key", |_previous| {
        Err(ProbeError::Callback(Box::new(AppError::InvalidInput(
            "refused by callback".to_string(),
        ))))
    })
    .expect_err("callback error");
    let ProbeError::Callback(inner) = err else {
        panic!("callback error must stay in the Callback variant");
    };
    assert!(
        matches!(*inner, AppError::InvalidInput(_)),
        "回调的 AppError 类别不得被端口吞掉或改写"
    );
}
