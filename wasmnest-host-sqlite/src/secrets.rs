//! 属主密钥存储的 SQLite 实现
//!
//! 端口定义在 `wasmnest_host_api_core::secrets`；本模块只做 `plugin_secrets` 表的
//! 行存取（属主 + key 复合主键）。权限门、键白名单、明文不落日志仍由宿主域函数
//! 负责——这里不认识调用方，也不解释业务。
//!
//! 错误串沿用宿主域的既有口径：`database error: {rusqlite}`（WIT 结果逐字透传）。

use std::sync::{Arc, Mutex};

use rusqlite::{params, OptionalExtension};
use wasmnest_host_api_core::secrets::SecretsStore;

use crate::Database;

/// `plugin_secrets` 表的窄存取实现
pub struct SqliteSecretsStore {
    db: Arc<Mutex<Database>>,
}

impl SqliteSecretsStore {
    /// 绑定宿主主库连接（与其他仓储共用同一个 `Arc`）
    pub fn new(db: Arc<Mutex<Database>>) -> Self {
        Self { db }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Database> {
        self.db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl SecretsStore for SqliteSecretsStore {
    fn get(&self, owner: &str, key: &str) -> Result<Option<String>, String> {
        let db = self.lock();
        db.conn()
            .query_row(
                "SELECT value FROM plugin_secrets WHERE plugin_id = ?1 AND key = ?2",
                params![owner, key],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| format!("database error: {}", e))
    }

    fn set(&self, owner: &str, key: &str, value: &str) -> Result<(), String> {
        let now = chrono::Utc::now().to_rfc3339();
        let db = self.lock();
        db.conn()
            .execute(
                "INSERT INTO plugin_secrets (plugin_id, key, value, updated_at) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(plugin_id, key) DO UPDATE SET value = ?3, updated_at = ?4",
                params![owner, key, value, now],
            )
            .map(|_| ())
            .map_err(|e| format!("database error: {}", e))
    }

    fn delete(&self, owner: &str, key: &str) -> Result<(), String> {
        let db = self.lock();
        db.conn()
            .execute(
                "DELETE FROM plugin_secrets WHERE plugin_id = ?1 AND key = ?2",
                params![owner, key],
            )
            .map(|_| ())
            .map_err(|e| format!("database error: {}", e))
    }

    fn keys(&self, owner: &str) -> Result<Vec<String>, String> {
        let db = self.lock();
        let mut stmt = db
            .conn()
            .prepare("SELECT key FROM plugin_secrets WHERE plugin_id = ?1 ORDER BY key")
            .map_err(|e| format!("database error: {}", e))?;
        let rows = stmt
            .query_map(params![owner], |row| row.get::<_, String>(0))
            .map_err(|e| format!("database error: {}", e))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| format!("database error: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    fn store() -> SqliteSecretsStore {
        let db = Database::new(std::path::Path::new(":memory:")).expect("in-memory db");
        db.init_schema().expect("init schema");
        SqliteSecretsStore::new(Arc::new(Mutex::new(db)))
    }

    #[test]
    fn roundtrip_overwrite_delete_and_keys() {
        let store = store();
        assert_eq!(store.get("p1", "jwt.key").unwrap(), None);
        store.set("p1", "jwt.key", "v1").unwrap();
        store.set("p1", "other", "v2").unwrap();
        store.set("p2", "jwt.key", "other-owner").unwrap();

        assert_eq!(store.get("p1", "jwt.key").unwrap().as_deref(), Some("v1"));
        assert_eq!(
            store.get("p2", "jwt.key").unwrap().as_deref(),
            Some("other-owner"),
            "属主隔离"
        );
        store.set("p1", "jwt.key", "v1-new").unwrap();
        assert_eq!(
            store.get("p1", "jwt.key").unwrap().as_deref(),
            Some("v1-new"),
            "覆盖写"
        );
        assert_eq!(store.keys("p1").unwrap(), vec!["jwt.key", "other"]);
        assert_eq!(store.keys("p2").unwrap(), vec!["jwt.key"]);

        store.delete("p1", "jwt.key").unwrap();
        assert_eq!(store.get("p1", "jwt.key").unwrap(), None);
        assert_eq!(store.keys("p1").unwrap(), vec!["other"]);
        // 删除不存在键幂等
        store.delete("p1", "missing").unwrap();
    }
}
