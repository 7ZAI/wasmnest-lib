//! 插件 KV 窄仓储的 SQLite 实现
//!
//! 端口定义在 `wasmnest-host-api-core::kv`，本模块只实现「怎么存」：
//! `plugin_storage` 表的读写、**同锁内的原子读改写**、insert-if-absent 迁移。
//! 权限门、系统空间守卫、错误分类都在核心——本文件不认识它们。
//!
//! 锁纪律：`Database` 的 `std::sync::Mutex` 是**同步**锁，临界区内只有 rusqlite
//! 同步调用（无 `.await`），与迁移前 `PluginStorage` 的锁形态一致。`update_json_once`
//! 的回调也在锁内执行——这是「读到的必是最近提交值、写出的必落在下一个读者之前」
//! 的唯一实现方式；把回调挪到锁外就会退回丢失更新。

use std::sync::{Arc, Mutex};

use rusqlite::OptionalExtension;
use wasmnest_host_api_core::kv::PluginKvRepository;

use crate::Database;

/// `plugin_storage` 表的 SQLite 仓储（双端宿主共用一份实现）
pub struct SqliteKvRepository {
    db: Arc<Mutex<Database>>,
}

impl SqliteKvRepository {
    /// 绑定宿主主库连接（与核心共用同一个 `Arc`，锁即同一把）
    pub fn new(db: Arc<Mutex<Database>>) -> Self {
        Self { db }
    }

    /// 取锁（中毒恢复：调用方 panic 不该让存储面永久不可用）
    fn lock(&self) -> std::sync::MutexGuard<'_, Database> {
        self.db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// 当前时间戳（与迁移前 `PluginStorage` 同格式：RFC 3339）
fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

impl PluginKvRepository for SqliteKvRepository {
    fn get_json(&self, owner: &str, key: &str) -> Result<Option<String>, String> {
        let db = self.lock();
        let mut stmt = db
            .conn()
            .prepare("SELECT value FROM plugin_storage WHERE plugin_id = ?1 AND key = ?2")
            .map_err(|e| e.to_string())?;
        stmt.query_row(rusqlite::params![owner, key], |row| row.get::<_, String>(0))
            .optional()
            .map_err(|e| e.to_string())
    }

    fn set_json(&self, owner: &str, key: &str, json: &str) -> Result<(), String> {
        let db = self.lock();
        db.conn()
            .execute(
                "INSERT INTO plugin_storage (plugin_id, key, value, updated_at) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(plugin_id, key) DO UPDATE SET value = ?3, updated_at = ?4",
                rusqlite::params![owner, key, json, now()],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn delete(&self, owner: &str, key: &str) -> Result<(), String> {
        let db = self.lock();
        db.conn()
            .execute(
                "DELETE FROM plugin_storage WHERE plugin_id = ?1 AND key = ?2",
                rusqlite::params![owner, key],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn update_json_once(
        &self,
        owner: &str,
        key: &str,
        f: &mut dyn FnMut(Option<String>) -> Result<String, String>,
    ) -> Result<(), String> {
        // 全程同一把锁：读 → 回调（恰好一次）→ 写。回调 Err 直接返回，不写。
        let db = self.lock();
        let previous = {
            let mut stmt = db
                .conn()
                .prepare("SELECT value FROM plugin_storage WHERE plugin_id = ?1 AND key = ?2")
                .map_err(|e| e.to_string())?;
            stmt.query_row(rusqlite::params![owner, key], |row| row.get::<_, String>(0))
                .optional()
                .map_err(|e| e.to_string())?
        };
        let next = f(previous)?;
        db.conn()
            .execute(
                "INSERT INTO plugin_storage (plugin_id, key, value, updated_at) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(plugin_id, key) DO UPDATE SET value = ?3, updated_at = ?4",
                rusqlite::params![owner, key, next, now()],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn has_any(&self, owner: &str) -> Result<bool, String> {
        let db = self.lock();
        let mut stmt = db
            .conn()
            .prepare("SELECT EXISTS(SELECT 1 FROM plugin_storage WHERE plugin_id = ?1)")
            .map_err(|e| e.to_string())?;
        let exists: i64 = stmt
            .query_row(rusqlite::params![owner], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        Ok(exists != 0)
    }

    fn clear_all(&self, owner: &str) -> Result<(), String> {
        let db = self.lock();
        db.conn()
            .execute(
                "DELETE FROM plugin_storage WHERE plugin_id = ?1",
                rusqlite::params![owner],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn insert_json_if_absent(&self, owner: &str, key: &str, json: &str) -> Result<(), String> {
        let db = self.lock();
        db.conn()
            .execute(
                "INSERT OR IGNORE INTO plugin_storage (plugin_id, key, value, updated_at) \
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![owner, key, json, now()],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn repo() -> SqliteKvRepository {
        let db = Database::new(std::path::Path::new(":memory:")).expect("open memory db");
        db.init_schema().expect("init schema");
        SqliteKvRepository::new(Arc::new(Mutex::new(db)))
    }

    /// 往返 + 属主隔离 + 删除幂等
    #[test]
    fn roundtrip_is_isolation_and_idempotent_delete() {
        let repo = repo();
        repo.set_json("p1", "k", &json!({"a": 1}).to_string())
            .expect("set");
        assert_eq!(
            repo.get_json("p1", "k").expect("get"),
            Some(json!({"a": 1}).to_string())
        );
        assert_eq!(repo.get_json("p2", "k").expect("get other"), None);
        repo.delete("p1", "k").expect("delete");
        assert_eq!(repo.get_json("p1", "k").expect("get"), None);
        repo.delete("p1", "k").expect("delete again");
    }

    /// 原子更新：回调恰好一次、可见前值、失败不写
    #[test]
    fn update_once_calls_callback_exactly_once_and_skips_write_on_error() {
        let repo = repo();
        let mut calls = 0;
        repo.update_json_once("p1", "k", &mut |previous| {
            calls += 1;
            assert_eq!(previous, None, "首次更新应读到 None");
            Ok(json!(1).to_string())
        })
        .expect("first update");
        assert_eq!(calls, 1);

        // 失败回调：不写、不重试
        let mut calls = 0;
        let err = repo
            .update_json_once("p1", "k", &mut |previous| {
                calls += 1;
                assert_eq!(previous.as_deref(), Some("1"));
                Err("boom".to_string())
            })
            .expect_err("回调失败必须上抛");
        assert_eq!(err, "boom");
        assert_eq!(calls, 1, "回调不得重试");
        assert_eq!(
            repo.get_json("p1", "k").expect("get"),
            Some("1".to_string()),
            "回调失败不得落半状态"
        );
    }

    /// insert-if-absent：已有值优先（文件迁移不得覆盖更新的 DB 值）
    #[test]
    fn insert_if_absent_keeps_existing_value() {
        let repo = repo();
        repo.set_json("p1", "k", &json!("db").to_string())
            .expect("seed");
        repo.insert_json_if_absent("p1", "k", &json!("file").to_string())
            .expect("migrate");
        assert_eq!(
            repo.get_json("p1", "k").expect("get"),
            Some(json!("db").to_string())
        );
        repo.insert_json_if_absent("p1", "new", &json!("file").to_string())
            .expect("migrate new");
        assert_eq!(
            repo.get_json("p1", "new").expect("get"),
            Some(json!("file").to_string())
        );
    }

    /// has_any / clear_all 只作用于本属主
    #[test]
    fn has_any_and_clear_all_are_owner_scoped() {
        let repo = repo();
        assert!(!repo.has_any("p1").expect("empty"));
        repo.set_json("p1", "k", &json!(1).to_string())
            .expect("set");
        repo.set_json("p2", "k", &json!(2).to_string())
            .expect("set");
        assert!(repo.has_any("p1").expect("has"));
        repo.clear_all("p1").expect("clear");
        assert!(!repo.has_any("p1").expect("cleared"));
        assert!(repo.has_any("p2").expect("other kept"));
    }
}
