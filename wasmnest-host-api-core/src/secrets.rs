//! 属主密钥窄存取口
//!
//! `host-auth-center` 的密钥托管（`plugin_secrets` 表）已整域迁宿主；宿主域函数
//! 需要读写主库，但核心不再交裸连接。本端口只提供「按属主分区的行存取」：
//! 属主隔离、明文不落日志、权限门仍在宿主域函数入口，实现只做 SQL。
//!
//! 错误串按既有可见口径由实现产出（`database error: {e}`），宿主的 WIT 结果
//! 逐字透传——迁移不改 guest 文案。

/// 属主密钥存储（对象安全；实现随上下文实例）
pub trait SecretsStore: Send + Sync {
    /// 读属主的一个密钥（缺行 = `None`）
    fn get(&self, owner: &str, key: &str) -> Result<Option<String>, String>;

    /// 写入 / 覆盖属主密钥
    fn set(&self, owner: &str, key: &str, value: &str) -> Result<(), String>;

    /// 删除属主密钥（键不存在也成功）
    fn delete(&self, owner: &str, key: &str) -> Result<(), String>;

    /// 列举属主密钥名（按 key 升序；不返回值本身）
    fn keys(&self, owner: &str) -> Result<Vec<String>, String>;
}

/// 内存实现（无头测试 / 未装配宿主的默认；语义与 SQLite 实现一致）
#[derive(Debug, Default)]
pub struct MemorySecretsStore {
    rows: std::sync::Mutex<std::collections::BTreeMap<(String, String), String>>,
}

impl SecretsStore for MemorySecretsStore {
    fn get(&self, owner: &str, key: &str) -> Result<Option<String>, String> {
        Ok(self
            .rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(owner.to_string(), key.to_string()))
            .cloned())
    }

    fn set(&self, owner: &str, key: &str, value: &str) -> Result<(), String> {
        self.rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((owner.to_string(), key.to_string()), value.to_string());
        Ok(())
    }

    fn delete(&self, owner: &str, key: &str) -> Result<(), String> {
        self.rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(owner.to_string(), key.to_string()));
        Ok(())
    }

    fn keys(&self, owner: &str) -> Result<Vec<String>, String> {
        let rows = self
            .rows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut keys: Vec<String> = rows
            .keys()
            .filter(|(o, _)| o == owner)
            .map(|(_, k)| k.clone())
            .collect();
        keys.sort();
        Ok(keys)
    }
}
