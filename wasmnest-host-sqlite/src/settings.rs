//! 设置项窄读口的 SQLite 实现
//!
//! 端口定义在 `wasmnest_host_api_core::settings`。本模块只做「按键读一行」——
//! 表形状与连接仍在 [`Database`]，写侧（`auth-setting-set`）继续由宿主调用
//! `Database::set_setting`，两边共用同一份 `settings` 表与同一把库锁。

use std::sync::{Arc, Mutex};

use wasmnest_host_api_core::settings::SettingsStore;

use crate::Database;

/// 主库 `settings` 表的只读视图
pub struct SqliteSettingsStore {
    db: Arc<Mutex<Database>>,
}

impl SqliteSettingsStore {
    /// 绑定宿主主库连接（与 KV / 授权账本共用同一个 `Arc`，锁即同一把）
    pub fn new(db: Arc<Mutex<Database>>) -> Self {
        Self { db }
    }
}

impl SettingsStore for SqliteSettingsStore {
    fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        let db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        db.get_setting(key).map_err(|e| e.to_string())
    }

    fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        let db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        db.set_setting(key, value).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    #[test]
    fn setting_roundtrip_and_overwrite() {
        let db = Database::new(std::path::Path::new(":memory:")).expect("in-memory db");
        db.init_schema().expect("init schema");
        let store = SqliteSettingsStore::new(Arc::new(Mutex::new(db)));

        assert_eq!(store.get_setting("pairing_code_ttl").unwrap(), None);
        store.set_setting("pairing_code_ttl", "600").unwrap();
        assert_eq!(
            store.get_setting("pairing_code_ttl").unwrap().as_deref(),
            Some("600")
        );
        store.set_setting("pairing_code_ttl", "900").unwrap();
        assert_eq!(
            store.get_setting("pairing_code_ttl").unwrap().as_deref(),
            Some("900")
        );
    }
}
